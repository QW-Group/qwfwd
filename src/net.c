// net.c

#include "qwfwd.h"

cvar_t				*net_ip;
cvar_t				*net_port;

int					net_socket;
int					net_socket6 = INVALID_SOCKET;
net_addr_t			net_from;
int					net_from_socket;
sizebuf_t			net_message;
static byte			net_message_buffer[MSG_BUF_SIZE];

//=============================================================================

int NET_GetPacket(int s, sizebuf_t *msg)
{
	int ret;
	net_addr_t from;
	char text[NET_ADDRSTRLEN];
	socklen_t fromlen = sizeof(from);

	SZ_Clear(msg);

	net_from_socket = s;

	ret = recvfrom(s, (char *)msg->data, msg->maxsize, 0, &from.sa, &fromlen);

	if (ret == SOCKET_ERROR)
	{
		if (qerrno == EWOULDBLOCK)
			return false;

		if (qerrno == EMSGSIZE)
		{
			Sys_Printf ("NET_GetPacket: Oversize packet\n");
			return false;
		}

		if (qerrno == ECONNRESET)
		{
			Sys_DPrintf ("NET_GetPacket: Connection was forcibly closed\n");
			return false;
		}

		Sys_Error ("NET_GetPacket: recvfrom: (%i): %s", qerrno, strerror (qerrno));
	}

	NET_CopyAddress(&net_from, &from.sa, fromlen);
	if (ret >= msg->maxsize)
	{
		Sys_Printf ("NET_GetPacket: Oversize packet from %s\n", NET_BaseAdrToString(&net_from, text, sizeof(text)));
		return false;
	}

	msg->cursize = ret;
	msg->data[ret] = 0;

	return ret;
}

//=============================================================================

void NET_SendPacket(int s, int length, const void *data, const net_addr_t *to)
{
	socklen_t addrlen = to->sa.sa_family == AF_INET6 ? sizeof(to->v6) : sizeof(to->v4);

	if (sendto(s, (const char *) data, length, 0, &to->sa, addrlen) == SOCKET_ERROR)
	{
		if (qerrno == EWOULDBLOCK)
			return;

		if (qerrno == ECONNREFUSED)
			return;

		Sys_Printf ("NET_SendPacket: sendto: (%i): %s\n", qerrno, strerror (qerrno));
	}
}

//=============================================================================

int NET_UDP_OpenSocket(int family, const net_addr_t *local)
{
	int s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
	unsigned long nonblocking = 1;
	int ipv6_only = 1;

	if (s == INVALID_SOCKET)
	{
		Sys_Printf("NET_UDP_OpenSocket: socket: (%i): %s\n", qerrno, strerror(qerrno));
		return INVALID_SOCKET;
	}

	if (family == AF_INET6 &&
	    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&ipv6_only, sizeof(ipv6_only)) == SOCKET_ERROR)
	{
		Sys_Printf("NET_UDP_OpenSocket: IPV6_V6ONLY: %i\n", qerrno);
		closesocket(s);
		return INVALID_SOCKET;
	}

	if (ioctlsocket(s, FIONBIO, &nonblocking) == SOCKET_ERROR)
	{
		Sys_Printf("NET_UDP_OpenSocket: FIONBIO: (%i): %s\n", qerrno, strerror(qerrno));
		closesocket(s);
		return INVALID_SOCKET;
	}

	if (local)
	{
		net_addr_t address = *local;
		socklen_t length = family == AF_INET6 ? sizeof(address.v6) : sizeof(address.v4);
#ifdef __APPLE__
		address.sa.sa_len = length;
#endif
		if (bind(s, &address.sa, length) == SOCKET_ERROR)
		{
			Sys_Printf("NET_UDP_OpenSocket: bind: (%i): %s\n", qerrno, strerror(qerrno));
			closesocket(s);
			return INVALID_SOCKET;
		}
	}

	return s;
}

qbool NET_ParseIPv4(const char *host, struct in_addr *address)
{
	address->s_addr = inet_addr(host);
	return address->s_addr != INADDR_NONE || !strcmp(host, "255.255.255.255");
}

void NET_CopyAddress(net_addr_t *address, const struct sockaddr *source, size_t length)
{
	memset(address, 0, sizeof(*address));
	if (source->sa_family == AF_INET && length >= sizeof(address->v4))
		memcpy(&address->v4, source, sizeof(address->v4));
	else if (source->sa_family == AF_INET6 && length >= sizeof(address->v6))
	{
		memcpy(&address->v6, source, sizeof(address->v6));
		if (IN6_IS_ADDR_V4MAPPED(&address->v6.sin6_addr))
		{
			struct sockaddr_in ipv4 = {0};
			ipv4.sin_family = AF_INET;
			ipv4.sin_port = address->v6.sin6_port;
			memcpy(&ipv4.sin_addr, &address->v6.sin6_addr.s6_addr[12], sizeof(ipv4.sin_addr));
			*address = (net_addr_t){.v4 = ipv4};
		}
	}
}

qbool NET_ParseNumericAddress(const char *host, net_addr_t *address)
{
	struct in_addr ipv4;
	struct addrinfo hints = {0}, *result;

	if (NET_ParseIPv4(host, &ipv4))
	{
		*address = (net_addr_t){.v4 = {.sin_family = AF_INET, .sin_addr = ipv4}};
		return true;
	}

	if (!strchr(host, ':'))
		return false;
	hints.ai_family = AF_INET6;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_flags = AI_NUMERICHOST;
	if (getaddrinfo(host, NULL, &hints, &result))
		return false;
	NET_CopyAddress(address, result->ai_addr, result->ai_addrlen);
	freeaddrinfo(result);
	return address->sa.sa_family != AF_UNSPEC;
}

unsigned short NET_GetPort(const net_addr_t *address)
{
	return ntohs(address->sa.sa_family == AF_INET6 ? address->v6.sin6_port : address->v4.sin_port);
}

void NET_SetPort(net_addr_t *address, unsigned short port)
{
	if (address->sa.sa_family == AF_INET6)
		address->v6.sin6_port = htons(port);
	else
		address->v4.sin_port = htons(port);
}

qbool NET_CompareAddress(const net_addr_t *a, const net_addr_t *b)
{
	return NET_CompareBaseAddress(a, b) && NET_GetPort(a) == NET_GetPort(b);
}

qbool NET_CompareBaseAddress(const net_addr_t *a, const net_addr_t *b)
{
	if (a->sa.sa_family != b->sa.sa_family)
		return false;
	if (a->sa.sa_family == AF_INET)
		return a->v4.sin_addr.s_addr == b->v4.sin_addr.s_addr;
	if (a->sa.sa_family == AF_INET6)
		return a->v6.sin6_scope_id == b->v6.sin6_scope_id &&
		       !memcmp(&a->v6.sin6_addr, &b->v6.sin6_addr, sizeof(a->v6.sin6_addr));
	return false;
}

char *NET_BaseAdrToString(const net_addr_t *a, char *buf, size_t bufsize)
{
	if (a->sa.sa_family == AF_INET6)
	{
		char ip[INET6_ADDRSTRLEN] = "";
		inet_ntop(AF_INET6, &a->v6.sin6_addr, ip, sizeof(ip));
		if (a->v6.sin6_scope_id)
			snprintf(buf, bufsize, "%s%%%u", ip, (unsigned int)a->v6.sin6_scope_id);
		else
			strlcpy(buf, ip, bufsize);
	}
	else if (a->sa.sa_family != AF_INET || !inet_ntop(AF_INET, &a->v4.sin_addr, buf, bufsize))
		strlcpy(buf, "unknown", bufsize);
	return buf;
}

char *NET_AdrToString(const net_addr_t *a, char *buf, size_t bufsize)
{
	char ip[NET_ADDRSTRLEN];
	NET_BaseAdrToString(a, ip, sizeof(ip));
	snprintf(buf, bufsize, a->sa.sa_family == AF_INET6 ? "[%s]:%u" : "%s:%u", ip, (unsigned int)NET_GetPort(a));
	return buf;
}

//=============================================================================

#define	PACKET_HEADER 8 /* FIXME: WTF IS THAT? */

/*
===============
Netchan_OutOfBand

Sends an out-of-band datagram
================
*/
void Netchan_OutOfBand(int s, const net_addr_t *adr, int length, byte *data)
{
	sizebuf_t send1;
	byte send_buf[MAX_MSGLEN + PACKET_HEADER];

	SZ_InitEx(&send1, send_buf, sizeof(send_buf), true);

	// write the packet header
	MSG_WriteLong(&send1, -1);	// -1 sequence means out of band
	// write data
	SZ_Write(&send1, data, length);

	if (send1.overflowed)
	{
		Sys_Printf("Netchan_OutOfBand: overflowed\n");
		return; // ah, should not happens
	}

	// send the datagram
	NET_SendPacket(s, send1.cursize, send1.data, adr);
}

/*
===============
Netchan_OutOfBandPrint

Sends a text message in an out-of-band datagram
================
*/
void Netchan_OutOfBandPrint(int s, const net_addr_t *adr, const char *format, ...)
{
	char string[MAX_MSGLEN + PACKET_HEADER]; // string size should be somehow linked with Netchan_OutOfBand()
	va_list argptr;

	va_start(argptr, format);
	vsnprintf(string, sizeof (string), format, argptr);
	va_end(argptr);

	Netchan_OutOfBand(s, adr, strlen (string), (byte *) string);
}

//=============================================================================

/*
====================
NET_Init
====================
*/
void NET_Init (void)
{
	char *ip = (*ps.params.ip) ? ps.params.ip : "0.0.0.0";
	char port[64] = {0};
	net_addr_t local;
	unsigned short listen_port;
	cvar_t *net_ip6 = Cvar_Get("net_ip6", "", CVAR_NOSET);

	snprintf(port, sizeof(port), "%d", 	ps.params.port ? ps.params.port : QWFWD_DEFAULT_PORT);

	if (*ps.params.ip) // if cmd line - force it, so we have priority over cfg
		net_ip	 = Cvar_FullSet("net_ip", ip, CVAR_NOSET);
	else
		net_ip	 = Cvar_Get("net_ip",	  ip, CVAR_NOSET);

	if (ps.params.port) // if cmd line - force it, so we have priority over cfg
		net_port = Cvar_FullSet("net_port",	port, CVAR_NOSET);
	else
		net_port = Cvar_Get("net_port",		port, CVAR_NOSET);

	if (!NET_ParseNumericAddress(*net_ip->string ? net_ip->string : "0.0.0.0", &local) ||
	    local.sa.sa_family != AF_INET)
		Sys_Error("NET_Init: invalid IPv4 bind address %s", net_ip->string);
	listen_port = net_port->integer;
	NET_SetPort(&local, listen_port);
	net_socket = NET_UDP_OpenSocket(AF_INET, &local);
	if (net_socket == INVALID_SOCKET)
		Sys_Error("NET_Init: failed to initialize IPv4 socket");

	if (*net_ip6->string)
	{
		if (!listen_port)
		{
			socklen_t address_size = sizeof(local.v4);
			if (getsockname(net_socket, &local.sa, &address_size) == SOCKET_ERROR)
				Sys_Error("NET_Init: couldn't get the assigned IPv4 port");
			listen_port = NET_GetPort(&local);
		}
		if (!NET_ParseNumericAddress(net_ip6->string, &local) || local.sa.sa_family != AF_INET6)
			Sys_Error("NET_Init: invalid IPv6 bind address %s", net_ip6->string);
		NET_SetPort(&local, listen_port);
		net_socket6 = NET_UDP_OpenSocket(AF_INET6, &local);
		if (net_socket6 == INVALID_SOCKET)
			Sys_Error("NET_Init: failed to initialize IPv6 socket");
		Sys_Printf("qwfwd: listening on [%s]:%u\n", net_ip6->string, (unsigned int)listen_port);
	}

	// init the message buffer
	SZ_InitEx(&net_message, net_message_buffer, sizeof(net_message_buffer), false);

	Sys_DPrintf("UDP Initialized\n");
}

