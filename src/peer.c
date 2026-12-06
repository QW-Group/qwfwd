/*
	peer.c
*/

#include "qwfwd.h"

peer_t *peers = NULL;
static int userid = 0;

static int GetGlobalProbeSocketsOpen(void) {
	int count = 0;
	peer_t *p;
	for (p = peers; p; p = p->next) {
		if (p->ps == ps_pingprobe) {
			int i;
			for (i = 0; i < p->num_probes; i++) {
				if (p->probes[i].s != INVALID_SOCKET)
					count++;
			}
		}
	}
	return count;
}

#define MAX_TOTAL_PROBE_SOCKETS 64

// Records which peer (and which of its probe sockets, if any) owns each entry
// of the pollfd array, so readiness can be handed back to the owner by pointer
// instead of by array position. See FWD_network_update().
typedef struct {
	peer_t  *peer;
	probe_t *probe; // NULL when the entry is the peer's main socket
} pfd_owner_t;

// Both are complete connectionless packets, including the 0xffffffff
// out-of-band header the receiver checks before parsing the command.
static const char probe_payload_qw[] = {0xff, 0xff, 0xff, 0xff, 'p', 'i', 'n', 'g', '\n'};
static const char probe_payload_gen[] = {0xff, 0xff, 0xff, 0xff, A2A_PING, 0};

// Probes must retransmit exactly what they first sent, so both send sites take
// the payload from here.
static void FWD_ProbePayload(const peer_t *p, const void **payload, int *payload_len)
{
	if (p->proto == pr_qw) {
		*payload = probe_payload_qw;
		*payload_len = sizeof(probe_payload_qw);
	} else {
		*payload = probe_payload_gen;
		*payload_len = sizeof(probe_payload_gen);
	}
}

cvar_t *sv_pathprobe_enable;
cvar_t *sv_pathprobe_count;
cvar_t *sv_pathprobe_delay;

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

peer_t	*FWD_peer_new(const net_addr_t *to, const net_addr_t *from, int client_socket, const char *userinfo, int qport, protocol_t proto)
{
	peer_t *p;
	int s = INVALID_SOCKET;
	qbool new_peer = false;
	qbool family_changed;
	int family = to->sa.sa_family;

	if (!SV_IsWhitelisted(to))
		return NULL;

	// check for bans.
	if (SV_IsBanned(to))
		return NULL;

	// we probably already have such peer, reuse it then
	p = FWD_peer_by_addr(from);
	family_changed = p && p->to.sa.sa_family != family;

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
	else if (family_changed || (p->proto == pr_q3 && proto == pr_q3 && p->ps == ps_challenge && p->qport != qport))
	{
		net_addr_t local = {0};
		int i;

		// A family change requires a new socket. A new Q3 handshake needs its own port.
		local.sa.sa_family = family;
		if ((s = NET_UDP_OpenSocket(family, &local)) == INVALID_SOCKET)
			return NULL;
		// Probe sockets belong to the old destination and may include p->s.
		for (i = 0; i < p->num_probes; i++) {
			if (p->probes[i].s != INVALID_SOCKET && p->probes[i].s != p->s)
				closesocket(p->probes[i].s);
			p->probes[i].s = INVALID_SOCKET;
		}
		p->num_probes = 0;
		closesocket(p->s);
		p->connect = 0;
	}

	if (s != INVALID_SOCKET)
		p->s = s;
	p->from		= *from;
	p->to		= *to;
	p->client_socket = client_socket;
	p->ps		= (!new_peer && !family_changed && (proto == pr_q3 || p->ps == ps_pingprobe)) ? p->ps : ps_challenge; // do not reset state for q3 or ongoing probes in case of peer reusing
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
	int i;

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

	// free probes if any
	for (i = 0; i < peer->num_probes; i++) {
		if (peer->probes[i].s != INVALID_SOCKET && peer->probes[i].s != peer->s) {
			closesocket(peer->probes[i].s);
			peer->probes[i].s = INVALID_SOCKET;
		}
	}

	// free all data related to peer
	if (peer->s) { // there should be no zero socket, it's stdin
		closesocket(peer->s);
		peer->s = INVALID_SOCKET;
	}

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
		else if (!p->connect_pending && (p->ps == ps_challenge || p->ps == ps_connecting) &&
			 cur_time - p->connect > 2)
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

// Start probing for the best source port
void FWD_PeerStartProbing(peer_t *p) {
  int count = sv_pathprobe_count->integer;
  int i;
  const void *payload;
  int payload_len;

  if (count < 1)
    count = 1;
  if (count > MAX_PING_PROBES)
    count = MAX_PING_PROBES;

  // Close any existing probe sockets to prevent leaks on reuse
  for (i = 0; i < p->num_probes; i++) {
    if (p->probes[i].s != INVALID_SOCKET && p->probes[i].s > 0 &&
        p->probes[i].s != p->s) {
      closesocket(p->probes[i].s);
    }
  }

  p->ps = ps_pingprobe;
  p->num_probes = 0;
  memset(p->probes, 0, sizeof(p->probes));
  for (i = 0; i < MAX_PING_PROBES; i++) {
    p->probes[i].s = INVALID_SOCKET;
  }
  p->probe_start_time = Sys_DoubleTime();

  FWD_ProbePayload(p, &payload, &payload_len);

  // Use existing socket as first probe
  if (p->s != INVALID_SOCKET) {
    // Discard whatever is already queued on it. On a reconnect this socket has
    // been carrying game traffic or replies from an earlier probe. Packets
    // arriving after this drain are validated by FWD_ProcessProbes().
    // NOTE: recvfrom() directly, not NET_GetPacket() - our caller
    // (SVC_DirectConnect) is still using net_message/net_from.
    char drain[MSG_BUF_SIZE];
    while (recvfrom(p->s, drain, sizeof(drain), 0, NULL, NULL) >= 0)
      ;

    p->probes[0].s = p->s;
    p->probes[0].send_time = Sys_DoubleTime();
    p->probes[0].rtt = -1;
    p->probes[0].samples_sent = 1;
    p->num_probes++;
    NET_SendPacket(p->s, payload_len, payload, &p->to);
  }

  // Create additional sockets
  for (i = p->num_probes; i < count; i++) {
    if (GetGlobalProbeSocketsOpen() >= MAX_TOTAL_PROBE_SOCKETS) {
      Sys_DPrintf(
          "Global probe socket limit reached (%d), skipping probe socket\n",
          MAX_TOTAL_PROBE_SOCKETS);
      break;
    }

    int s = NET_UDP_OpenSocket(p->to.sa.sa_family, NULL);
    if (s != INVALID_SOCKET) {
      p->probes[p->num_probes].s = s;
      p->probes[p->num_probes].send_time = Sys_DoubleTime();
      p->probes[p->num_probes].rtt = -1;
      p->probes[p->num_probes].samples_sent = 1;
      p->num_probes++;
      NET_SendPacket(s, payload_len, payload, &p->to);
    }
  }

  Sys_DPrintf("Started probing %d ports for peer %s\n", p->num_probes, p->name);
}

// Check if probing is done or timed out
static void FWD_CheckProbeCompletion(peer_t *p) {
  int i;
  int best_idx = -1;
  double best_rtt = 99999.0;
  double timeout = sv_pathprobe_delay->value / 1000.0;
  qbool all_finished = true;

  if (timeout <= 0.0)
    timeout = 1.0;
  if (timeout > 10.0)
    timeout = 10.0;

  // Check if all probes are finished
  for (i = 0; i < p->num_probes; i++) {
    if (p->probes[i].samples_received < PROBE_SAMPLES_COUNT) {
      all_finished = false;
    }
  }

  // Only proceed if we timed out or all probes finished
  if (!all_finished && Sys_DoubleTime() - p->probe_start_time <= timeout)
    return;

  // Find best RTT
  for (i = 0; i < p->num_probes; i++) {
    if (p->probes[i].rtt > 0 && p->probes[i].rtt < best_rtt) {
      best_rtt = p->probes[i].rtt;
      best_idx = i;
    }
  }

  if (best_idx != -1) {
    struct sockaddr_storage local_storage;
    socklen_t local_len = sizeof(local_storage);
    net_addr_t local_addr;
    char port[16];
    p->s = p->probes[best_idx].s;
    if (getsockname(p->s, (struct sockaddr *)&local_storage, &local_len) == 0) {
      NET_CopyAddress(&local_addr, (struct sockaddr *)&local_storage, local_len);
      snprintf(port, sizeof(port), "%u", (unsigned)NET_GetPort(&local_addr));
    }
    else
      strlcpy(port, "unknown", sizeof(port));

    Sys_DPrintf("Probe finished in %.2f ms. Source port %s: min proxy-server RTT %.2f ms (%d/%d replies, %d ports)\n",
                (Sys_DoubleTime() - p->probe_start_time) * 1000.0,
                port, best_rtt * 1000.0,
                p->probes[best_idx].samples_received, PROBE_SAMPLES_COUNT,
                p->num_probes);

    // Notify client about the best ping found
    if (p->proto == pr_qw) {
      Netchan_OutOfBandPrint(p->client_socket, &p->from,
                             "%c[qwfwd] Source port %s: min proxy-server RTT %.2f ms (%d/%d replies, %d ports)\n", A2C_PRINT,
                             port, best_rtt * 1000.0,
                             p->probes[best_idx].samples_received,
                             PROBE_SAMPLES_COUNT, p->num_probes);
    } else {
      Netchan_OutOfBandPrint(p->client_socket, &p->from,
                             "print\n[qwfwd] Source port %s: min proxy-server RTT %.2f ms (%d/%d replies, %d ports)\n",
                             port, best_rtt * 1000.0,
                             p->probes[best_idx].samples_received,
                             PROBE_SAMPLES_COUNT, p->num_probes);
    }

  } else {
    Sys_DPrintf("Probe finished. No reply, using default.\n");
    // Keep the original socket, including if no probe socket was available.
  }

  // Close other sockets
  for (i = 0; i < p->num_probes; i++) {
    if (p->probes[i].s != p->s && p->probes[i].s != INVALID_SOCKET) {
      closesocket(p->probes[i].s);
      p->probes[i].s = INVALID_SOCKET;
    }
  }

  // Send connection packet to client now that we are ready
  if (p->proto == pr_qw) {
    Netchan_OutOfBandPrint(p->client_socket, &p->from, "%c", S2C_CONNECTION);
  } else {
    Netchan_OutOfBandPrint(p->client_socket, &p->from, "connectResponse");
  }

  p->ps = ps_connecting;
  p->connect = 0;
}

// Process incoming packets on probe sockets.
// Readiness comes from probes[i].revents, which FWD_network_update() copied out
// of the pollfd array right after qpoll(). Do NOT index a pollfd array by
// position here: the peer list can change while we are draining net_socket.
static void FWD_ProcessProbes(peer_t *p) {
  int i;
  const void *payload;
  int payload_len;

  FWD_ProbePayload(p, &payload, &payload_len);

  for (i = 0; i < p->num_probes; i++) {
    if (p->probes[i].s != INVALID_SOCKET) {
      if (p->probes[i].revents & POLLIN) {
        qbool received = false;
        // Drain this batch before sending the next probe, so queued duplicate
        // ACKs cannot be timed against that next probe's send timestamp.
        while (NET_GetPacket(p->probes[i].s, &net_message)) {
          if (!received &&
              p->probes[i].samples_received < p->probes[i].samples_sent &&
              NET_CompareAddress(&p->to, &net_from) &&
              net_message.cursize == 1 && net_message.data[0] == A2A_ACK) {
            double rtt = Sys_DoubleTime() - p->probes[i].send_time;

            received = true;
            p->probes[i].samples_received++;

            if (p->probes[i].rtt == -1 || rtt < p->probes[i].rtt) {
              p->probes[i].rtt = rtt;
            }
            Sys_DPrintf("Pathprobe reply on socket %d, sample %d, RTT %.2f ms\n",
                        p->probes[i].s, p->probes[i].samples_received,
                        rtt * 1000.0);
          }
        }
        if (received && p->probes[i].samples_sent < PROBE_SAMPLES_COUNT) {
          p->probes[i].samples_sent++;
          p->probes[i].send_time = Sys_DoubleTime();
          NET_SendPacket(p->probes[i].s, payload_len, payload, &p->to);
        }
      }
    }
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

static void FWD_ReadClients(int listener)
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

static void FWD_network_update(void) {
  net_pollfd_t *pfds = NULL;
  pfd_owner_t *owners = NULL;
  int nfds = 0;
  int max_fds = 3; // net + net6 + stdin
  int retval;
  int net_idx = -1;
  int net6_idx = -1;
#ifndef _WIN32
  int stdin_idx = -1;
#endif
  peer_t *p;
  int i;

  // Calculate max FDs needed, and clear stale readiness from the previous
  // iteration so a peer we do not poll this time never looks ready.
  for (p = peers; p; p = p->next) {
    p->revents = 0;
    for (i = 0; i < p->num_probes; i++) {
      p->probes[i].revents = 0;
    }

    if (p->ps == ps_pingprobe) {
      max_fds += p->num_probes;
    } else {
      max_fds++;
    }
  }

  pfds = Sys_malloc(sizeof(net_pollfd_t) * max_fds);
  // owners[i] records who owns pfds[i]. Sys_malloc() zeroes, so entries we
  // never fill in (net_socket, stdin) stay { NULL, NULL } and are skipped.
  owners = Sys_malloc(sizeof(pfd_owner_t) * max_fds);

  // select on main server socket
  pfds[nfds].fd = net_socket;
  pfds[nfds].events = POLLIN;
  pfds[nfds].revents = 0;
  net_idx = nfds++;

  if (net_socket6 != INVALID_SOCKET) {
    pfds[nfds].fd = net_socket6;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    net6_idx = nfds++;
  }

  for (p = peers; p; p = p->next) {
    // select on peers sockets
    if (p->ps == ps_pingprobe) {
      for (i = 0; i < p->num_probes && nfds < max_fds; i++) {
        if (p->probes[i].s != INVALID_SOCKET) {
          pfds[nfds].fd = p->probes[i].s;
          pfds[nfds].events = POLLIN;
          pfds[nfds].revents = 0;
          owners[nfds].peer = p;
          owners[nfds].probe = &p->probes[i];
          nfds++;
        }
      }
    } else if (nfds < max_fds) {
      pfds[nfds].fd = p->s;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      owners[nfds].peer = p;
      owners[nfds].probe = NULL;
      nfds++;
    }
  }

// if not DLL - read stdin
#ifndef APP_DLL
#ifndef _WIN32
  // try read stdin only if connected to a terminal.
  if (isatty(STDIN) && isatty(STDOUT) && nfds < max_fds) {
    pfds[nfds].fd = STDIN;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    stdin_idx = nfds++;
  }
#endif // _WIN32
#endif

retry:
  // Wake for input or the next server probe batch, with a 100 ms housekeeping limit.
  retval = qpoll(pfds, nfds, (QRY_ProbeTimeoutUs(100000) + 999) / 1000);
  if (retval < 0) {
    if (errno == EINTR) {
      goto retry;
    }
    perror("poll");
    Sys_free(owners);
    Sys_free(pfds);
    return;
  }

  // Copy readiness out of pfds and onto the owning peer/probe *now*, while the
  // pfds <-> peers mapping is still valid. Draining net_socket below can create
  // new peers (SVC_DirectConnect() -> FWD_peer_new() prepends to 'peers') and
  // can move an existing peer into ps_pingprobe with a different socket count,
  // so any later walk of 'peers' no longer lines up with pfds positionally.
  for (i = 0; i < nfds; i++) {
    if (owners[i].probe) {
      owners[i].probe->revents = pfds[i].revents;
    } else if (owners[i].peer) {
      owners[i].peer->revents = pfds[i].revents;
    }
  }

  // read console input.
  // NOTE: we do not do that if we are in DLL mode...
  {
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    // STDIN gets no pollfd entry on Windows: WSAPoll() handles sockets only.
    // The Windows half of Sys_ReadSTDIN() polls the console with
    // _kbhit()/_getch() and ignores the fd_set, so it has to be called every
    // iteration or console commands never get read.
    Sys_ReadSTDIN(&ps, rfds);
#else
    if (stdin_idx != -1 && (pfds[stdin_idx].revents & POLLIN)) {
      FD_SET(STDIN, &rfds);
      Sys_ReadSTDIN(&ps, rfds);
    }
#endif
  }

  // if we have input packets on the listeners, then read them
  if (net_idx != -1 && (pfds[net_idx].revents & POLLIN))
    FWD_ReadClients(net_socket);
  if (net6_idx != -1 && (pfds[net6_idx].revents & POLLIN))
    FWD_ReadClients(net_socket6);

  // now lets check peers sockets, perhaps we have input packets too.
  // NOTE: readiness is read from p->revents / p->probes[].revents, never by
  // indexing pfds here - 'peers' may have grown since pfds was built.
  // A peer created during this iteration has revents == 0 (Sys_malloc() zeroes)
  // and is simply picked up on the next pass.
  for (p = peers; p; p = p->next) {
    if (p->ps == ps_pingprobe) {
      FWD_ProcessProbes(p);

      // Check completion again in case we got last packet or timed out
      FWD_CheckProbeCompletion(p);
      continue; // Skip normal processing for this peer
    }

    if (p->ps != ps_drop && (p->revents & POLLIN)) {
      // yeah, we have packet, read it then
      for (;;) {
        if (!NET_GetPacket(p->s, &net_message))
          break;

        // check for bans.
        if (SV_IsBanned(&net_from))
          continue;

        // we should check is this packet from remote server, this may be some
        // evil packet from haxors...
        if (!NET_CompareAddress(&p->to, &net_from))
          continue;

        MSG_BeginReading();
        if (MSG_ReadLong() == -1) {
          if (MSG_BadRead())
            continue;

          if (!CL_ConnectionlessPacket(p))
            continue; // seems we do not need forward it

          NET_SendPacket(p->client_socket, net_message.cursize, net_message.data,
                         &p->from);
          continue;
        }

        if (!p->connect_pending && p->ps >= ps_connected)
          NET_SendPacket(p->client_socket, net_message.cursize, net_message.data,
                         &p->from);

        // qqshka: commented out
        //				time(&p->last);

      } // for (;;)
    } // if(POLLIN)

  } // for (p = peers; p; p = p->next)

  Sys_free(owners);
  Sys_free(pfds);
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
