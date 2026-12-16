/*
	peer.c
*/

#include "qwfwd.h"

peer_t *peers = NULL;
static int userid = 0;
static net_poll_t network_poll;

peer_t	*FWD_peer_by_addr(const net_addr_t *from)
{
	peer_t *p;

	for (p = peers; p; p = p->next)
	{
		if (NET_CompareAddress(&p->from, from))
			return p;
	}

	return NULL;
}

static int parse_color(const char *userinfo, const char *key)
{
	char tmp[MAX_INFO_STRING];
	int color;

	Info_ValueForKey(userinfo, key, tmp, sizeof(tmp));
	color = atoi(tmp);

	return (color < 0) ? 0 : ((color > 16) ? 16 : color);
}

peer_t	*FWD_peer_new(const net_addr_t *to, const net_addr_t *from, net_socket_t client_socket, const char *userinfo, int qport, protocol_t proto)
{
	peer_t *p;
	net_socket_t s = INVALID_SOCKET;
	qbool new_peer = false;
	qbool family_changed, protocol_changed;
	int family = to->sa.sa_family;

	if (!SV_IsWhitelisted(to))
		return NULL;

	// check for bans.
	if (SV_IsBanned(to))
		return NULL;

	// we probably already have such peer, reuse it then
	p = FWD_peer_by_addr(from);
	family_changed = p && p->to.sa.sa_family != family;
	protocol_changed = p && p->proto != proto;

	// next check for NEW peer only
	if ( !p )
	{
		new_peer = true; // it will be new peer

		if (FWD_peers_full())
			return NULL; // we already full!

		// NOTE: socket allocated here! Do not forget free it!!!
		if ((s = NET_UDP_OpenSocket(family, NULL)) == INVALID_SOCKET)
			return NULL; // out of sockets?

		p = Sys_malloc(sizeof(*p)); // alloc peer if needed
	}
	else if (family_changed || protocol_changed || (p->proto == pr_q3 && proto == pr_q3 && p->ps == ps_challenge && p->qport != qport))
	{
		net_addr_t local = {0};

		// A family change requires a new socket. A new Q3 handshake needs its own port.
		local.sa.sa_family = family;
		if ((s = NET_UDP_OpenSocket(family, &local)) == INVALID_SOCKET)
			return NULL;
		PathProbe_Cancel(p);
		closesocket(p->s);
		p->connect = 0;
	}

	// Only an exact retry can keep sampling the same upstream connection.
	if (p->probe && (!NET_CompareAddress(&p->to, to) || p->qport != qport))
		PathProbe_Cancel(p);

	if (s != INVALID_SOCKET)
	{
		p->s = s;
		// A new socket has no readiness result from the current poll.
		p->poll_index = NET_POLL_NONE;
	}
	p->from		= *from;
	p->to		= *to;
	p->client_socket = client_socket;
	p->ps		= (!new_peer && !family_changed && !protocol_changed && proto == pr_q3) ? p->ps : ps_challenge; // do not reset state for q3 in case of peer reusing
	p->qport	= qport;
	p->proto	= proto;
	strlcpy(p->userinfo, userinfo, sizeof(p->userinfo));
	Info_ValueForKey(userinfo, "name", p->name, sizeof(p->name));
	p->top          = parse_color(userinfo, "topcolor");
	p->bottom       = parse_color(userinfo, "bottomcolor");
	p->userid	= ( new_peer ) ? ++userid : p->userid; // do not bump userid in case of peer reusing

	time(&p->last);

	// link only new peer, in case of reusing it already done...
	if (new_peer)
	{
		p->next = peers;
		peers = p;
	}

	return p;
}

// free peer data, perform unlink if requested
static void FWD_peer_free(peer_t *peer, qbool unlink)
{
	if (!peer)
		return;

	if (unlink)
	{
		peer_t *next, *prev, *current;

		prev = NULL;
		current = peers;

		for ( ; current; )
		{
			next = current->next;

			if (peer == current)
			{
				if (prev)
					prev->next = next;
				else
					peers = next;

				break;
			}

			prev = current;
			current = next;
		}
	}

	// free all data related to peer
	PathProbe_Cancel(peer);
	if (peer->s != INVALID_SOCKET)
		closesocket(peer->s);
	Sys_free(peer);
}

static void FWD_check_timeout(void)
{
	byte msg_data[6];
	sizebuf_t msg;
	time_t cur_time;
	double d_cur_time;
	peer_t *p;

	SZ_InitEx(&msg, msg_data, sizeof(msg_data), true);

	cur_time = time(NULL);
	d_cur_time = Sys_DoubleTime();

	for (p = peers; p; p = p->next)
	{
		// this is helper for q3 to guess disconnect asap
		if (!p->connect_pending && p->proto == pr_q3)
		{
			if (cur_time - p->last > 1 && d_cur_time - p->q3_disconnect_check > 0.05 && p->ps == ps_connected)
			{
				p->q3_disconnect_check = d_cur_time;
				SZ_Clear(&msg);
				MSG_WriteLong(&msg, 0);
				MSG_WriteShort(&msg, p->qport);
				NET_SendPacket(p->s, msg.cursize, msg.data, &p->to);
			}
		}

		if (cur_time - p->last >= 15)
		{
			char address[NET_ADDRSTRLEN];
			Sys_DPrintf("peer %s timed out\n", NET_AdrToString(&p->from, address, sizeof(address)));
			p->ps = ps_drop;
		}
		else if (!p->connect_pending && !p->probe && p->ps == ps_challenge && cur_time - p->connect > 2)
		{
			p->connect = cur_time;
			Netchan_OutOfBandPrint(p->s, &p->to, "getchallenge%s", p->proto == pr_qw ? "\n" : "");
		}
	}
}

static void FWD_check_drop(void)
{
	peer_t *p, *next;

	for (p = peers; p; p = next)
	{
		next = p->next;

		if (p->ps != ps_drop)
			continue;

		char address[NET_ADDRSTRLEN];
		Sys_DPrintf("peer %s dropped\n", NET_AdrToString(&p->from, address, sizeof(address)));
		FWD_peer_free(p, true); // NOTE: 'p' is not valid after this function, so we remember 'next' before this function
	}
}

#define STUN_HEADER_SIZE 20

/*
=================
FWD_StunBindingPacket

Answers a STUN Binding request (RFC 8489) with the sender's address as seen by
the proxy (XOR-MAPPED-ADDRESS). Browsers cannot send raw UDP, so this is the
only way a web page can measure RTT to the proxy: list it as an ICE server
(stun:<ip>:<port>) and time how long the server-reflexive candidate takes to
arrive. No QW connection is made.
Returns true if the packet was STUN and must not be parsed as game traffic.
=================
*/
static qbool FWD_StunBindingPacket(void)
{
	static const byte magic_cookie[4] = { 0x21, 0x12, 0xA4, 0x42 };
	const byte *data = net_message.data;
	const qbool ipv6 = net_from.sa.sa_family == AF_INET6;
	const byte *port = (const byte *)(ipv6 ? &net_from.v6.sin6_port : &net_from.v4.sin_port);
	const byte *address = ipv6 ? net_from.v6.sin6_addr.s6_addr : (const byte *)&net_from.v4.sin_addr.s_addr;
	const int address_size = ipv6 ? 16 : 4;
	byte response[STUN_HEADER_SIZE + 8 + 16];
	int len = net_message.cursize;
	int pos, attr_len, i;

	if (len < STUN_HEADER_SIZE || memcmp(data + 4, magic_cookie, 4)) {
		return false;
	}

	// only a Binding request whose length field matches the datagram
	if ((!ipv6 && net_from.sa.sa_family != AF_INET) || data[0] != 0x00 || data[1] != 0x01 ||
	    ((data[2] << 8) | data[3]) != len - STUN_HEADER_SIZE) {
		return true;
	}

	// attributes below 0x8000 are comprehension-required and we know none
	pos = STUN_HEADER_SIZE;
	while (pos + 4 <= len) {
		if (data[pos] < 0x80) {
			return true;
		}
		attr_len = (data[pos + 2] << 8) | data[pos + 3];
		pos += 4 + ((attr_len + 3) & ~3); // values are padded to 4 bytes
	}
	if (pos != len) {
		return true;
	}

	// cookie and transaction id echo back
	memcpy(response, data, STUN_HEADER_SIZE);
	response[0] = 0x01; // Binding success response
	response[1] = 0x01;
	response[2] = 0;
	response[3] = (byte)(8 + address_size);
	response[20] = 0x00; // XOR-MAPPED-ADDRESS
	response[21] = 0x20;
	response[22] = 0;
	response[23] = (byte)(4 + address_size);
	response[24] = 0;
	response[25] = ipv6 ? 0x02 : 0x01;
	response[26] = port[0] ^ magic_cookie[0];
	response[27] = port[1] ^ magic_cookie[1];
	// The address mask uses the cookie and, for IPv6, the transaction ID.
	for (i = 0; i < address_size; i++) {
		response[28 + i] = address[i] ^ data[4 + i];
	}

	NET_SendPacket(net_from_socket, STUN_HEADER_SIZE + 8 + address_size, response, &net_from);
	return true;
}

static void FWD_ReadClients(net_socket_t listener)
{
	peer_t *p;
	qbool connectionless;
	int cnt;

	// read it
	for(;;)
	{
		if (!NET_GetPacket(listener, &net_message))
			break;

		// check for bans.
		if (SV_IsBanned(&net_from))
			continue;

		if (net_message.cursize == 1 && net_message.data[0] == A2A_ACK)
		{
			if (QRY_SV_PingReply() || net_from.sa.sa_family == AF_INET)
				continue;
		}

		// answer STUN Binding requests (browser RTT probes) without forwarding them
		if (FWD_StunBindingPacket())
			continue;

		MSG_BeginReading();
		connectionless = (MSG_ReadLong() == -1);

		if (connectionless)
		{
			if (MSG_BadRead())
				continue;

			if (!SV_ConnectionlessPacket())
				continue; // seems we do not need forward it
		}

		// search in peers
		for (p = peers; p; p = p->next)
		{
			// we have this peer already, so forward/send packet to remote server
			if (NET_CompareAddress(&p->from, &net_from))
				break;
		}

		if (!p)
			continue;

		// forward data to the server/proxy
		if (p->ps >= ps_connected)
		{
			cnt = p->connect_pending ? 0 : 1;

			// A QW client packet starts with two sequence numbers and a little-endian qport.
			if (p->proto == pr_qw && !connectionless && net_message.cursize > 10 &&
				net_message.data[10] == clc_stringcmd && !strcmp((char *)net_message.data + 11, "drop"))
			{
				unsigned short qport = net_message.data[8] | (net_message.data[9] << 8);
				if (qport != (unsigned short)p->qport)
					continue;

				p->ps = ps_drop;
				SVC_CancelConnectForRoute(p);
				cnt = 3; // Repeat the drop in case of packet loss.
			}

			for ( ; cnt > 0; cnt--)
				NET_SendPacket(p->s, net_message.cursize, net_message.data, &p->to);
		}

		// Keep the old connection alive while a new destination resolves.
		time(&p->last);
	}
}

static void FWD_network_update(void)
{
	peer_t *p;
	size_t ipv4, ipv6;
	size_t stdin_index = NET_POLL_NONE;
	short events;
	int timeout_us, ready;

	network_poll.count = 0;
	ipv4 = NET_PollAdd(&network_poll, net_socket, NET_POLL_READ);
	ipv6 = NET_PollAdd(&network_poll, net_socket6, NET_POLL_READ);
	timeout_us = QRY_ProbeTimeoutUs(100000);
	for (p = peers; p; p = p->next)
	{
		if (p->probe)
			timeout_us = PathProbe_Poll(p, &network_poll, timeout_us);
		else
			p->poll_index = NET_PollAdd(&network_poll, p->s, NET_POLL_READ);
	}

#if !defined(APP_DLL) && !defined(_WIN32)
	if (isatty(STDIN) && isatty(STDOUT))
		stdin_index = NET_PollAdd(&network_poll, STDIN, NET_POLL_READ);
#endif

	// Wake for input or the next probe batch, with a 100 ms housekeeping limit.
	timeout_us = NET_TCP_Poll(&network_poll, timeout_us);
	ready = NET_PollWait(&network_poll, timeout_us);
	if (ready < 0)
		return;

	Sys_ReadSTDIN(&ps, (NET_PollEvents(&network_poll, stdin_index) & NET_POLL_READ) != 0);

	events = NET_PollEvents(&network_poll, ipv4) | NET_PollEvents(&network_poll, ipv6);
	if (events & POLLNVAL)
		Sys_Error("FWD_network_update: invalid UDP listener");
	if (NET_PollEvents(&network_poll, ipv4) & (NET_POLL_READ | POLLERR))
		FWD_ReadClients(net_socket);
	if (NET_PollEvents(&network_poll, ipv6) & (NET_POLL_READ | POLLERR))
		FWD_ReadClients(net_socket6);

	// now lets check peers sockets, perhaps we have input packets too
	for (p = peers; p; p = p->next)
	{
		if (p->probe)
		{
			PathProbe_Service(p, &network_poll);
			continue;
		}
		events = NET_PollEvents(&network_poll, p->poll_index);
		if (events & POLLNVAL)
			p->ps = ps_drop;
		if (p->ps != ps_drop && (events & (NET_POLL_READ | POLLERR)))
		{
			// yeah, we have packet, read it then
			for (;;)
			{
				if (!NET_GetPacket(p->s, &net_message))
					break;

				// check for bans.
				if (SV_IsBanned(&net_from))
					continue;

				// we should check is this packet from remote server, this may be some evil packet from haxors...
				if (!NET_CompareAddress(&p->to, &net_from))
					continue;

				MSG_BeginReading();
				if (MSG_ReadLong() == -1)
				{
					if (MSG_BadRead())
						continue;

					if (!CL_ConnectionlessPacket(p))
						continue; // seems we do not need forward it

					NET_SendPacket(p->client_socket, net_message.cursize, net_message.data, &p->from);
					continue;
				}

				if (!p->connect_pending && p->ps >= ps_connected)
					NET_SendPacket(p->client_socket, net_message.cursize, net_message.data, &p->from);

// qqshka: commented out
//				time(&p->last);

			} // for (;;)
		}

	} // for (p = peers; p; p = p->next)

	NET_TCP_Service(&network_poll);
}

int FWD_peers_count(void)
{
	int cnt;
	peer_t *p;

	for (cnt = 0, p = peers; p; p = p->next)
	{
		cnt++;
	}

	return cnt;
}

qbool FWD_peers_full(void)
{
	return FWD_peers_count() >= maxclients->integer;
}

//======================================================

static void FWD_Cmd_ClList_f(void)
{
	peer_t *p;
	char ipport1[NET_ADDRSTRLEN];
	char ipport2[NET_ADDRSTRLEN];
	const int address_width = sizeof("xxx.xxx.xxx.xxx:xxxxx") - 1;
	int idx;
	time_t current = time(NULL);

	Sys_Printf("=== client list ===\n");
	Sys_Printf("##id## %-*s %-*s time name\n", address_width, "address from", address_width, "address to");
	Sys_Printf("-----------------------------------------------------------------------\n");

	for (idx = 1, p = peers; p; p = p->next, idx++)
	{
		Sys_Printf("%6d %-*s %-*s %4d %s\n",
			p->userid,
			address_width, NET_AdrToString(&p->from, ipport1, sizeof(ipport1)),
			address_width, NET_AdrToString(&p->to,   ipport2, sizeof(ipport2)),
			(int)(current - p->connect)/60, p->name);
	}

	Sys_Printf("-----------------------------------------------------------------------\n");
	Sys_Printf("%d clients\n", idx-1);
}

//======================================================

void FWD_update_peers(void)
{
	FWD_network_update();
	FWD_check_timeout();
	FWD_check_drop();
}

//======================================================

void FWD_Init(void)
{
	peers = NULL;
	userid = 0;

	Cmd_AddCommand("cllist", FWD_Cmd_ClList_f);
}

void FWD_Shutdown(void)
{
	while (peers)
		FWD_peer_free(peers, true);
	free(network_poll.fds);
	network_poll = (net_poll_t){0};
}
