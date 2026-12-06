/*
	svc.c
*/

#include "qwfwd.h"
#include <stdint.h>

/*
=================
SVC_GetChallenge

Returns a challenge number that can be used
in a subsequent client_connect command.
We do this to prevent denial of service attacks that
flood the server with invalid connection IPs.  With a
challenge, they must give a valid IP address.
=================
*/

// MAX_CHALLENGES is made large to prevent a denial
// of service attack that could cycle all of them
// out before legitimate users connected
#define	MAX_CHALLENGES	1024

typedef struct
{
	net_addr_t		adr;
	int						challenge;
	time_t					time;
	protocol_t				proto;
} challenge_t;

static challenge_t		challenges[MAX_CHALLENGES];	// to prevent invalid IPs from connecting

// find challenge for address if any
static unsigned int FindChallengeForAddr(const net_addr_t *addr)
{
	unsigned int i;

	for (i = 0; i < MAX_CHALLENGES; i++)
	{
		if (NET_CompareAddress(addr, &challenges[i].adr))
		{
			break; // found
		}
	}

	return i;
}

// see if the challenge is valid
static qbool CheckChallenge( int challenge )
{
	unsigned int i = FindChallengeForAddr(&net_from);

	if (i >= MAX_CHALLENGES)
	{
		Netchan_OutOfBandPrint(net_from_socket, &net_from, "%c\nNo challenge for address.\n", A2C_PRINT);
		return false;
	}

	if (challenge != challenges[i].challenge)
	{
		Netchan_OutOfBandPrint(net_from_socket, &net_from, "%c\nBad challenge.\n", A2C_PRINT);
		return false;
	}

	return true; // good!
}

static void SVC_GetChallenge ( protocol_t proto )
{
	time_t	oldestTime;
	int		i, oldest;
	char	buf[256];

	oldest = 0;
	oldestTime = 0x7fffffff;

	// see if we already have a challenge for this ip
	for (i = 0 ; i < MAX_CHALLENGES; i++)
	{
		if (NET_CompareAddress(&net_from, &challenges[i].adr))
			break;

		if (challenges[i].time < oldestTime)
		{
			oldestTime = challenges[i].time;
			oldest = i;
		}
	}

	if (i == MAX_CHALLENGES)
	{
		// overwrite the oldest
		i = oldest;
		challenges[i].challenge = (int32_t)(((uint32_t)rand() << 16) ^ (uint32_t)rand());
		challenges[i].adr		= net_from;
		challenges[i].time		= time(NULL);
	}

	// overwrite proto in any case!
	challenges[i].proto	= proto;

	if ( challenges[i].proto == pr_q3 )
	{
		peer_t *p = FWD_peer_by_addr( &net_from );
		if ( p && p->ps == ps_connected )
		{
			Sys_DPrintf("challenge q3 overwrite trick!\n");
			challenges[i].challenge = p->challenge; // use challenge from q3 server since q3 packets encrypted with it...
		}
	}

	if ( developer->integer )
	{
		Sys_DPrintf("challenge %s: %s %d\n", challenges[i].proto == pr_qw ? "qw" : "q3", NET_AdrToString(&net_from, buf, sizeof(buf)), challenges[i].challenge);
	}

	// send it back
	if ( challenges[i].proto == pr_qw )
	{
		char *over;

		snprintf(buf, sizeof(buf), "%c%i", S2C_CHALLENGE, challenges[i].challenge);

		over = buf + strlen(buf) + 1;

		Netchan_OutOfBand(net_from_socket, &net_from, over-buf, (byte*) buf);
	}
	else
	{
		Netchan_OutOfBandPrint(net_from_socket, &net_from, "challengeResponse %i", challenges[i].challenge);	
	}
}

/*
==================
SVC_DirectConnect

A connection request that did not come from the master
==================
*/

static qbool CheckProtocol( int ver, protocol_t proto )
{
	if ( proto == pr_qw )
	{
		if (ver != QW_PROTOCOL_VERSION)
		{
			Netchan_OutOfBandPrint (net_from_socket, &net_from, "%c\nServer is version " QW_VERSION ".\n", A2C_PRINT);
			Sys_DPrintf ("* rejected connect from version %i\n", ver);
			return false;
		}
	}
	else
	{
#if 0 // who care which version it is?
		if (ver != 68)
		{
			Netchan_OutOfBandPrint (net_from_socket, &net_from, "%c\nServer is version 68.\n", A2C_PRINT);
			Sys_DPrintf ("* rejected connect from version %i\n", ver);
			return false;
		}
#endif
	}

	return true;
}

static qbool CheckUserinfo( char *userinfobuf, unsigned int bufsize, char *userinfo )
{
	strlcpy (userinfobuf, userinfo, bufsize);

	// and now validate userinfo
	if ( !ValidateUserInfo( userinfobuf ) )
	{
		Netchan_OutOfBandPrint (net_from_socket, &net_from, "%c\nInvalid userinfo. Restart your qwcl\n", A2C_PRINT);
		return false;
	}

	return true;
}

#define MAX_PENDING_CONNECTS 64
#define MAX_PENDING_CONNECTS_PER_IP 8

typedef struct
{
	net_addr_t from;
	int socket, port, qport, challenge;
	protocol_t proto;
	char host[MAX_PRX_HOST];
	char userinfo[MAX_INFO_STRING];
} connect_request_t;

typedef struct connect_lookup
{
	struct connect_lookup *next;
	net_addr_t owner;
	char host[];
} connect_lookup_t;

typedef struct pending_connect
{
	struct pending_connect *next;
	connect_request_t request;
	connect_lookup_t *lookup;
} pending_connect_t;

static pending_connect_t *pending_connects;
static connect_lookup_t *connect_lookups;

static void SVC_FinishConnect(connect_request_t *request, const net_addr_t *address)
{
	net_addr_t to = *address;
	char text[NET_ADDRSTRLEN];
	peer_t *p;

	NET_SetPort(&to, request->port);
	p = FWD_peer_new(&to, &request->from, request->socket, request->userinfo, request->qport, request->proto);

	Sys_DPrintf("peer %s %s\n", NET_AdrToString(&request->from, text, sizeof(text)),
		    p ? "added or reused" : "was not added");
	if (!p)
		return;

	strlcpy(p->prx_host, request->host, sizeof(p->prx_host));

	// The cvar is the server-wide default; a client may opt out per
	// connection with a "pathprobe" userinfo key. It stays a kill switch:
	// when disabled no client can turn probing back on.
	// Q3 does not support this probe method.
	if (sv_pathprobe_enable->integer && request->proto == pr_qw)
	{
		char val[64];

		Info_ValueForKey(request->userinfo, "pathprobe", val, sizeof(val));
		if (!val[0] || atoi(val))
		{
			if (p->ps == ps_challenge)
				FWD_PeerStartProbing(p);
			else if (p->ps == ps_pingprobe)
				Sys_DPrintf("Peer already probing, ignoring duplicate connect\n");
			else
				Sys_DPrintf("Peer reused, skipping probe (state %d)\n", p->ps);
		}
	}

	if (request->proto == pr_qw)
	{
		// A probing peer gets its S2C_CONNECTION when the probe completes.
		if (p->ps != ps_pingprobe)
			Netchan_OutOfBandPrint(request->socket, &request->from, "%c", S2C_CONNECTION);
	}
	else if (p->ps == ps_connected)
	{
		if (p->challenge == request->challenge)
			Netchan_OutOfBandPrint(request->socket, &request->from, "connectResponse");
		else
			Netchan_OutOfBandPrint(request->socket, &request->from, "print\n/reconnect ASAP!\n");
	}
}

static void SVC_ConnectError(connect_request_t *request, const char *message)
{
	if (request->proto == pr_qw)
		Netchan_OutOfBandPrint(request->socket, &request->from, "%c\n%s\n", A2C_PRINT, message);
	else
		Netchan_OutOfBandPrint(request->socket, &request->from, "print\n%s\n", message);
}

static qbool SVC_ProxyFull(connect_request_t *request)
{
	char message[MAX_INFO_STRING + 32];

	if (!FWD_peers_full())
		return false;

	snprintf(message, sizeof(message), "proxy@%s is full\n", hostname->string);
	SVC_ConnectError(request, message);
	return true;
}

static void SVC_RemovePendingConnect(pending_connect_t **link)
{
	pending_connect_t *pending = *link;
	peer_t *p = FWD_peer_by_addr(&pending->request.from);
	if (p)
		p->connect_pending = false;
	*link = pending->next;
	Sys_free(pending);
}

static qbool SVC_SameRoute(const connect_request_t *request, const char *host, unsigned short port, const char *userinfo)
{
	char current_chain[MAX_PRX_HOST], requested_chain[MAX_PRX_HOST];

	if ((unsigned short)request->port != port || stricmp(host, request->host))
		return false;

	Info_ValueForKey(userinfo, QWFWD_PRX_KEY, current_chain, sizeof(current_chain));
	Info_ValueForKey(request->userinfo, QWFWD_PRX_KEY, requested_chain, sizeof(requested_chain));
	return !stricmp(current_chain, requested_chain);
}

void SVC_CancelConnectForRoute(peer_t *p)
{
	pending_connect_t **link;

	for (link = &pending_connects; *link; link = &(*link)->next)
	{
		connect_request_t *request = &(*link)->request;

		if (!NET_CompareAddress(&request->from, &p->from))
			continue;

		if (request->proto == p->proto && request->qport == p->qport &&
			SVC_SameRoute(request, p->prx_host, NET_GetPort(&p->to), p->userinfo))
			SVC_RemovePendingConnect(link);
		return;
	}
}

static void SVC_ConnectResolved(const net_addr_t *address, void *arg);

static connect_lookup_t *SVC_LookupConnectHost(connect_request_t *request)
{
	connect_lookup_t *lookup;
	int count = 0, count_for_ip = 0;

	for (lookup = connect_lookups; lookup; lookup = lookup->next)
	{
		if (!stricmp(lookup->host, request->host))
			return lookup;
		count++;
		if (NET_CompareBaseAddress(&lookup->owner, &request->from))
			count_for_ip++;
	}

	// Keep the lookup charged to its owner until the DNS callback runs.
	if (count_for_ip >= MAX_PENDING_CONNECTS_PER_IP)
	{
		SVC_ConnectError(request, "Too many DNS requests from your IP");
		return NULL;
	}

	if (count >= MAX_PRX_DNS_REQUESTS)
	{
		SVC_ConnectError(request, "Proxy DNS queue is full");
		return NULL;
	}

	lookup = Sys_malloc(sizeof(*lookup) + strlen(request->host) + 1);
	lookup->owner = request->from;
	strcpy(lookup->host, request->host);
	if (!NET_DNS_Resolve(lookup->host, AF_UNSPEC, SVC_ConnectResolved, lookup))
	{
		SVC_ConnectError(request, "Proxy DNS queue is full");
		Sys_free(lookup);
		return NULL;
	}

	lookup->next = connect_lookups;
	connect_lookups = lookup;
	return lookup;
}

static qbool SVC_CompleteConnect(pending_connect_t *pending, const net_addr_t *address)
{
	connect_request_t *request = &pending->request;
	unsigned int i = FindChallengeForAddr(&request->from);

	if (ps.wanttoexit || i >= MAX_CHALLENGES ||
		challenges[i].challenge != request->challenge || challenges[i].proto != request->proto ||
		SV_IsBanned(&request->from))
		return true;

	if (stricmp(pending->lookup->host, request->host))
	{
		// A newer connect asked for another host while this lookup was running.
		connect_lookup_t *lookup = SVC_LookupConnectHost(request);
		if (lookup)
		{
			pending->lookup = lookup;
			return false;
		}
	}
	else if (address)
	{
		if (FWD_peer_by_addr(&request->from) || !SVC_ProxyFull(request))
			SVC_FinishConnect(request, address);
	}
	else
	{
		char message[sizeof(request->host) + 32];
		snprintf(message, sizeof(message), "Could not resolve %s", request->host);
		SVC_ConnectError(request, message);
	}

	return true;
}

static void SVC_ConnectResolved(const net_addr_t *address, void *arg)
{
	connect_lookup_t *lookup = arg, **lookup_link = &connect_lookups;
	pending_connect_t **link = &pending_connects, *pending;

	while (*lookup_link != lookup)
		lookup_link = &(*lookup_link)->next;
	*lookup_link = lookup->next;

	while ((pending = *link) != NULL)
	{
		if (pending->lookup != lookup || !SVC_CompleteConnect(pending, address))
		{
			link = &pending->next;
			continue;
		}

		SVC_RemovePendingConnect(link);
	}

	Sys_free(lookup);
}

static void SVC_StartConnect(connect_request_t *request, const net_addr_t *address)
{
	pending_connect_t **link = &pending_connects, *pending;
	peer_t *p;
	qbool same_pending_route;
	int count = 0, count_for_ip = 0;

	while ((pending = *link) != NULL)
	{
		if (NET_CompareAddress(&pending->request.from, &request->from))
			break;
		if (NET_CompareBaseAddress(&pending->request.from, &request->from))
			count_for_ip++;
		link = &pending->next;
		count++;
	}

	same_pending_route = pending && pending->request.proto == request->proto &&
		SVC_SameRoute(request, pending->request.host, pending->request.port, pending->request.userinfo);
	p = FWD_peer_by_addr(&request->from);
	if (!(same_pending_route && p) && SVC_ProxyFull(request))
	{
		if (pending && !same_pending_route)
			SVC_RemovePendingConnect(link);
		return;
	}

	if (address->sa.sa_family != AF_UNSPEC)
	{
		if (pending)
			SVC_RemovePendingConnect(link);
		SVC_FinishConnect(request, address);
		return;
	}

	if (!pending)
	{
		connect_lookup_t *lookup;

		if (count >= MAX_PENDING_CONNECTS)
		{
			SVC_ConnectError(request, "Proxy has too many pending connections");
			return;
		}
		if (count_for_ip >= MAX_PENDING_CONNECTS_PER_IP)
		{
			SVC_ConnectError(request, "Too many pending connections from your IP");
			return;
		}
		lookup = SVC_LookupConnectHost(request);
		if (!lookup)
			return;
		pending = Sys_malloc(sizeof(*pending));
		pending->lookup = lookup;
		pending->next = NULL;
		*link = pending;
	}
	else if (stricmp(pending->lookup->host, request->host))
	{
		connect_lookup_t *lookup;

		// Join a lookup already in flight. A new name waits for the current lookup to finish.
		for (lookup = connect_lookups; lookup; lookup = lookup->next)
		{
			if (!stricmp(lookup->host, request->host))
			{
				pending->lookup = lookup;
				break;
			}
		}
	}

	pending->request = *request;
	if (p)
	{
		time(&p->last);
		p->connect_pending = !(p->proto == pr_q3 && request->proto == pr_q3 &&
			p->qport == request->qport &&
			SVC_SameRoute(request, p->prx_host, NET_GetPort(&p->to), p->userinfo));
	}
}

static int SVC_ParseTarget(char *host, int default_port, net_addr_t *address)
{
	const char *port;
	unsigned long number;

	if (!NET_SplitHostPort(host, &port))
		return 0;
	if (!NET_ParseNumericAddress(host, address) && strchr(host, ':'))
		return 0;
	if (!port)
		return default_port;
	if (!*port || strspn(port, "0123456789") != strlen(port))
		return 0;

	number = strtoul(port, NULL, 10);
	return number <= 65535 ? (int)number : 0;
}

static void SVC_DirectConnect (void)
{
	unsigned int i = FindChallengeForAddr(&net_from);
	connect_request_t request = {0};
	net_addr_t target = {0};
	char *userinfo = request.userinfo, *prx = request.host, *at;
	int qport, port, challenge;
	protocol_t proto;

	if ( i >= MAX_CHALLENGES )
	{
		// here protocol is unknown
		Netchan_OutOfBandPrint(net_from_socket, &net_from, "%c\nNo challenge for address.\n", A2C_PRINT);
		return;
	}

	proto = challenges[i].proto;
	challenge = challenges[i].challenge;

	// different for qw and q3
	if ( proto == pr_qw )
	{
		// check version/protocol
		if ( !CheckProtocol( atoi( Cmd_Argv( 1 ) ), proto ) )
			return; // wrong protocol number

		// get qport
		qport = atoi( Cmd_Argv( 2 ) );

		// see if the challenge is valid
		if ( !CheckChallenge( atoi( Cmd_Argv( 3 ) ) ) )
			return; // wrong challenge

		// and now validate userinfo
		if ( !CheckUserinfo( userinfo, sizeof(request.userinfo), Cmd_Argv( 4 ) ) )
			return; // wrong userinfo
	}
	else
	{
		// and now validate userinfo
		if ( !CheckUserinfo( userinfo, sizeof(request.userinfo), Cmd_Argv( 1 ) ) )
			return; // wrong userinfo

		// check version/protocol
		if ( !CheckProtocol( atoi( Info_ValueForKey(userinfo, "protocol", prx, sizeof(request.host)) ), proto ) )
			return; // wrong protocol number

		// get qport
		qport = atoi( Info_ValueForKey(userinfo, "qport", prx, sizeof(request.host)) );

		// see if the challenge is valid
		if ( !CheckChallenge( atoi( Info_ValueForKey(userinfo, "challenge", prx, sizeof(request.host)) ) ) )
			return; // wrong challenge
	}

	// check prx setinfo key
	Info_ValueForKey(userinfo, QWFWD_PRX_KEY, prx, sizeof(request.host));
	if (!prx[0])
	{
		if ( proto == pr_qw )
		{
			Netchan_OutOfBandPrint (net_from_socket, &net_from, "%c\n" QWFWD_PRX_KEY " userinfo key is not set\n", A2C_PRINT);
		}
		else
		{
			Netchan_OutOfBandPrint (net_from_socket, &net_from, "print\n" QWFWD_PRX_KEY " userinfo key is not set\n");
		}
		return; // no proxy set
	}

	// check chaining
	if ((at = strchr(prx, '@')) && at[1])
	{
		Info_SetValueForKeyEx(userinfo, QWFWD_PRX_KEY, at+1, sizeof(request.userinfo), false);
		at[0] = 0; // truncate proxy chains
	}
	else
	{
		Info_RemoveKey(userinfo, QWFWD_PRX_KEY);
	}

	request.from = net_from;
	request.socket = net_from_socket;
	request.proto = proto;
	port = SVC_ParseTarget(prx, proto == pr_qw ? 27500 : 27960, &target);
	if (!port)
	{
		SVC_ConnectError(&request, "Invalid address in " QWFWD_PRX_KEY " userinfo key");
		return;
	}

	// put some identifier in userinfo so server/proxy can detect that client use qwfwd.
	Info_SetValueForStarKey(userinfo, "*qwfwd", QWFWD_VERSION_SHORT, sizeof(request.userinfo));

	request.port = port;
	request.qport = qport;
	request.challenge = challenge;
	SVC_StartConnect(&request, &target);
}

/*
================
SVC_Status

Responds with all the info that qplug or qspy can see
This message can be up to around 5k with worst case string lengths.
================
*/
#define STATUS_OLDSTYLE					0
#define	STATUS_SERVERINFO				1
#define	STATUS_PLAYERS					2
#define	STATUS_SPECTATORS				4
//#define STATUS_SPECTATORS_AS_PLAYERS	8 //for ASE - change only frags: show as "S"
//#define STATUS_SHOWTEAMS				16

static void SVC_Status (void)
{
	sizebuf_t buf;

	static byte buf_data[MSG_BUF_SIZE]; // static  - so it not allocated each time
	static char tmp[1024]; // static too

	int top, bottom, ping, opt, connect_t;
	char *name, *frags, *skin;
	peer_t *cl;

	SZ_InitEx(&buf, buf_data, sizeof(buf_data), true);

	MSG_WriteLong(&buf, -1);	// -1 sequence means out of band
	MSG_WriteChar(&buf, A2C_PRINT);

	opt = (Cmd_Argc() > 1) ? atoi(Cmd_Argv(1)) : 0;

	if (opt == STATUS_OLDSTYLE || (opt & STATUS_SERVERINFO))
	{
		snprintf(tmp, sizeof(tmp), "%s\n", ps.info);
		SZ_Print(&buf, tmp);
	}

	if (opt == STATUS_OLDSTYLE || (opt & (STATUS_PLAYERS | STATUS_SPECTATORS)))
	{
		for (cl = peers; cl; cl = cl->next)
		{
			top    = cl->top;
			bottom = cl->bottom;
			ping   = 666; //SV_CalcPing (cl);
			name   = cl->name;
			skin   = "";
			frags  = "0";
			connect_t = (int)(time(NULL) - cl->connect)/60; // not like it proper...

			snprintf(tmp, sizeof(tmp), "%i %s %i %i \"%s\" \"%s\" %i %i\n", cl->userid, frags, connect_t, ping, name, skin, top, bottom);

			SZ_Print(&buf, tmp);
		}
	}

	if (buf.overflowed)
		return; // overflowed

	// send the datagram
	NET_SendPacket(net_from_socket, buf.cursize, buf.data, &net_from);
}

/*
================
SVC_Ping

Just responds with an acknowledgement
================
*/
static void SVC_Ping (void)
{
	char data = A2A_ACK;

	NET_SendPacket(net_from_socket, 1, &data, &net_from);
}

/*
=================
SV_ConnectionlessPacket

A connectionless packet has four leading 0xff
characters to distinguish it from a game channel.
Clients that are in the game can still send
connectionless packets.
=================
*/

qbool SV_ConnectionlessPacket(void)
{
	qbool need_forward = false;
	char	*s;
	char	*c;

	MSG_BeginReading ();

	if (!QRY_HandleMasterReply() && !QRY_SV_ChallengeReply())
	{
		MSG_ReadLong ();		// skip the -1 marker

		s = MSG_ReadString ();//MSG_ReadStringLine ();

		// check for possibile huffmen compression for q3, zzz...
		if ( s[0] == 'c' && !strncmp(s, "connect ", sizeof("connect ")-1) )
		{
			unsigned int i = FindChallengeForAddr(&net_from);

			if ( i < MAX_CHALLENGES && challenges[i].proto == pr_q3 )
			{
				Huff_DecryptPacket(&net_message, 12);
				MSG_BeginReading();
				MSG_ReadLong();
				s = MSG_ReadString ();//MSG_ReadStringLine ();
			}
		}

//		Sys_Printf ("SV connectionless packet from %s:\n%s\n", inet_ntoa(net_from.v4.sin_addr), s);

		Cmd_TokenizeString (s);

		c = Cmd_Argv(0);

		if (!strcmp(c, "ping") || ( c[0] == A2A_PING && (c[1] == 0 || c[1] == '\n') ) )
			SVC_Ping();
		else if (!strcmp(c, "pingstatus"))
			SVC_QRY_PingStatus();
		else if (!strcmp(c,"connect"))
			SVC_DirectConnect();
		else if (!strcmp(c,"getchallenge"))
			SVC_GetChallenge( !strcmp(s,"getchallenge\n") ? pr_qw : pr_q3 );
		else if (!strcmp(c,"status"))
			SVC_Status();
		else if (!strcmp(c,"rcon"))
			need_forward = true; // we do not have own rcon command, we forward it to the server...
	}

	return need_forward;
}

