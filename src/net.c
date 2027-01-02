// net.c

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE // struct in6_pktinfo
#endif
#if defined(__APPLE__) && !defined(__APPLE_USE_RFC_3542)
#define __APPLE_USE_RFC_3542 // IPV6_RECVPKTINFO
#endif

#include "qwfwd.h"

#ifdef _WIN32
#include <mswsock.h>
static LPFN_WSARECVMSG net_wsarecvmsg;
#endif

static qbool net_ipv6_pktinfo;
static qbool net_ipv6_auto;

cvar_t				*net_ip;
cvar_t				*net_port;

net_socket_t		net_socket;
net_socket_t		net_socket6 = INVALID_SOCKET;
net_addr_t			net_from;
net_socket_t		net_from_socket;
sizebuf_t			net_message;
static byte			net_message_buffer[65536]; // See NET_GetPacket for the normal game packet limit.

//=============================================================================

#ifdef _WIN32
typedef WSACMSGHDR net_cmsghdr_t;
#define NET_CMSG_LEN WSA_CMSG_LEN
#define NET_CMSG_SPACE WSA_CMSG_SPACE
#define NET_CMSG_FIRSTHDR WSA_CMSG_FIRSTHDR
#define NET_CMSG_NXTHDR WSA_CMSG_NXTHDR
#define NET_CMSG_DATA WSA_CMSG_DATA
#else
typedef struct cmsghdr net_cmsghdr_t;
#define NET_CMSG_LEN CMSG_LEN
#define NET_CMSG_SPACE CMSG_SPACE
#define NET_CMSG_FIRSTHDR CMSG_FIRSTHDR
#define NET_CMSG_NXTHDR CMSG_NXTHDR
#define NET_CMSG_DATA CMSG_DATA
#endif

typedef union
{
	net_cmsghdr_t alignment;
	byte data[NET_CMSG_SPACE(sizeof(struct in6_pktinfo))];
} net_pktinfo_control_t;

static qbool NET_EnableIPv6PacketInfo(net_socket_t s)
{
	int enable = 1;
#ifdef _WIN32
	GUID recvmsg_id = WSAID_WSARECVMSG;
	DWORD bytes;

	if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &recvmsg_id, sizeof(recvmsg_id),
	             &net_wsarecvmsg, sizeof(net_wsarecvmsg), &bytes, NULL, NULL) == SOCKET_ERROR)
		return false;
	return setsockopt(s, IPPROTO_IPV6, IPV6_PKTINFO, (const char *)&enable, sizeof(enable)) != SOCKET_ERROR;
#else
	return setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &enable, sizeof(enable)) != SOCKET_ERROR;
#endif
}

static int NET_RecvIPv6Packet(net_socket_t s, byte *data, int capacity, struct sockaddr_storage *from,
                             struct in6_pktinfo *pktinfo)
{
	net_pktinfo_control_t control;
	net_cmsghdr_t *cmsg;
	int received;
	int flags;
#ifdef _WIN32
	WSABUF payload = { (ULONG)capacity, (char *)data };
	WSAMSG msg = {0};
	DWORD bytes;

	msg.name = (struct sockaddr *)from;
	msg.namelen = sizeof(*from);
	msg.lpBuffers = &payload;
	msg.dwBufferCount = 1;
	msg.Control.buf = (char *)control.data;
	msg.Control.len = sizeof(control.data);
	if (net_wsarecvmsg(s, &msg, &bytes, NULL, NULL) == SOCKET_ERROR)
		return SOCKET_ERROR;
	received = (int)bytes;
	flags = (int)msg.dwFlags;
#else
	struct iovec payload = { data, (size_t)capacity };
	struct msghdr msg = {0};

	msg.msg_name = from;
	msg.msg_namelen = sizeof(*from);
	msg.msg_iov = &payload;
	msg.msg_iovlen = 1;
	msg.msg_control = control.data;
	msg.msg_controllen = sizeof(control.data);
	received = (int)recvmsg(s, &msg, 0);
	if (received == SOCKET_ERROR)
		return SOCKET_ERROR;
	flags = msg.msg_flags;
#endif

	if (!(flags & MSG_CTRUNC))
	{
		for (cmsg = NET_CMSG_FIRSTHDR(&msg); cmsg; cmsg = NET_CMSG_NXTHDR(&msg, cmsg))
		{
			if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO &&
			    cmsg->cmsg_len >= NET_CMSG_LEN(sizeof(*pktinfo)))
			{
				memcpy(pktinfo, NET_CMSG_DATA(cmsg), sizeof(*pktinfo));
				break;
			}
		}
	}
	return received;
}

int NET_GetPacket(net_socket_t s, sizebuf_t *msg)
{
	int ret;
	int capacity = msg->maxsize;
	struct sockaddr_storage from = {0};
	struct in6_pktinfo pktinfo = {0};
	char text[NET_ADDRSTRLEN];
	socklen_t fromlen = sizeof(from);

	SZ_Clear(msg);

	net_from_socket = s;

	// The read-only master parser can use the full UDP datagram on a listener.
	// Keep the normal sizebuf capacity for game packet processing.
	if (msg == &net_message && (s == net_socket || s == net_socket6))
		capacity = sizeof(net_message_buffer);

	if (net_ipv6_pktinfo && s == net_socket6)
		ret = NET_RecvIPv6Packet(s, msg->data, capacity, &from, &pktinfo);
	else
		ret = recvfrom(s, (char *)msg->data, capacity, 0, (struct sockaddr *)&from, &fromlen);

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

		Sys_Error ("NET_GetPacket: UDP receive failed: (%i): %s", qerrno, strerror (qerrno));
	}

	NET_CopyAddress(&net_from, (const struct sockaddr *)&from, fromlen);
	if (ret >= capacity || (ret >= msg->maxsize && !QRY_IsExtendedMasterReply(msg->data, ret)))
	{
		Sys_Printf ("NET_GetPacket: Oversize packet from %s\n", NET_BaseAdrToString(&net_from, text, sizeof(text)));
		return false;
	}

	if (net_from.sa.sa_family == AF_INET6 && pktinfo.ipi6_ifindex && !IN6_IS_ADDR_MULTICAST(&pktinfo.ipi6_addr))
	{
		net_from.reply_ip6 = pktinfo.ipi6_addr;
		net_from.reply_ifindex = pktinfo.ipi6_ifindex;
	}

	msg->cursize = ret;
	msg->data[ret] = 0;

	return ret;
}

//=============================================================================

static int NET_SendIPv6Packet(net_socket_t s, int length, const void *data, const net_addr_t *to)
{
	net_pktinfo_control_t control = {0};
	net_cmsghdr_t *cmsg;
	struct in6_pktinfo pktinfo = {0};
#ifdef _WIN32
	WSABUF payload = { (ULONG)length, (char *)data };
	WSAMSG msg = {0};
	DWORD bytes;

	msg.name = (struct sockaddr *)&to->v6;
	msg.namelen = sizeof(to->v6);
	msg.lpBuffers = &payload;
	msg.dwBufferCount = 1;
	msg.Control.buf = (char *)control.data;
	msg.Control.len = sizeof(control.data);
#else
	struct iovec payload = { (void *)data, (size_t)length };
	struct msghdr msg = {0};

	msg.msg_name = (void *)&to->v6;
	msg.msg_namelen = sizeof(to->v6);
	msg.msg_iov = &payload;
	msg.msg_iovlen = 1;
	msg.msg_control = control.data;
	msg.msg_controllen = sizeof(control.data);
#endif

	cmsg = NET_CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = IPPROTO_IPV6;
	cmsg->cmsg_type = IPV6_PKTINFO;
	cmsg->cmsg_len = NET_CMSG_LEN(sizeof(pktinfo));
	pktinfo.ipi6_addr = to->reply_ip6;
	// Link-local sources require their zone. Use normal routing for other addresses.
	if (IN6_IS_ADDR_LINKLOCAL(&to->reply_ip6))
		pktinfo.ipi6_ifindex = to->reply_ifindex;
	memcpy(NET_CMSG_DATA(cmsg), &pktinfo, sizeof(pktinfo));

#ifdef _WIN32
	if (WSASendMsg(s, &msg, 0, &bytes, NULL, NULL) == SOCKET_ERROR)
		return SOCKET_ERROR;
	return (int)bytes;
#else
	return (int)sendmsg(s, &msg, 0);
#endif
}

// Group failures across destinations so a whole unreachable server list
// produces one diagnostic per address family and error code.
#define NET_SEND_ERROR_INTERVAL 60
#define NET_SEND_ERROR_SLOTS 16

typedef struct
{
	int family;
	int error;
	unsigned int suppressed;
} net_send_error_t;

static net_send_error_t send_errors[NET_SEND_ERROR_SLOTS];
static int send_error_count;
static unsigned int send_error_overflow;
static double send_error_deadline;

void NET_FlushSendErrors(double now)
{
	if (!send_error_count || now < send_error_deadline)
		return;

	for (int i = 0; i < send_error_count; i++)
	{
		const net_send_error_t *entry = &send_errors[i];
		if (entry->suppressed)
			Sys_Printf("NET_SendPacket: suppressed %u IPv%d UDP send failures (%d) in %d seconds\n",
			           entry->suppressed, entry->family == AF_INET6 ? 6 : 4, entry->error, NET_SEND_ERROR_INTERVAL);
	}
	if (send_error_overflow)
		Sys_Printf("NET_SendPacket: suppressed %u other UDP send failures in %d seconds\n",
		           send_error_overflow, NET_SEND_ERROR_INTERVAL);
	send_error_overflow = 0;
	send_error_count = 0;
}

static void NET_LogSendError(const net_addr_t *to, int error)
{
	char address[NET_ADDRSTRLEN];
	double now;
#ifdef _WIN32
	char message[256];
#else
	const char *message;
#endif

	if (error == EWOULDBLOCK || error == ECONNREFUSED)
		return;

	now = Sys_DoubleTime();
	NET_FlushSendErrors(now);
	for (int i = 0; i < send_error_count; i++)
	{
		net_send_error_t *entry = &send_errors[i];
		if (entry->family == to->sa.sa_family && entry->error == error)
		{
			entry->suppressed++;
			return;
		}
	}

	if (!send_error_count)
		send_error_deadline = now + NET_SEND_ERROR_INTERVAL;
	if (send_error_count == NET_SEND_ERROR_SLOTS)
	{
		send_error_overflow++;
		return;
	}
	send_errors[send_error_count++] = (net_send_error_t){to->sa.sa_family, error, 0};

#ifdef _WIN32
	if (!FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
	                    error, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), message, sizeof(message), NULL))
		strlcpy(message, "Winsock error", sizeof(message));
	message[strcspn(message, "\r\n")] = 0;
#else
	message = strerror(error);
#endif
	Sys_Printf("NET_SendPacket: UDP send to %s failed (%d): %s\n",
	           NET_AdrToString(to, address, sizeof(address)), error, message);
}

static qbool NET_IsRouteError(int error)
{
#ifdef _WIN32
	return error == WSAENETUNREACH || error == WSAEHOSTUNREACH || error == WSAEADDRNOTAVAIL;
#else
	return error == ENETUNREACH || error == EHOSTUNREACH || error == EADDRNOTAVAIL;
#endif
}

void NET_SendPacket(net_socket_t s, int length, const void *data, const net_addr_t *to)
{
	socklen_t addrlen = to->sa.sa_family == AF_INET6 ? sizeof(to->v6) : sizeof(to->v4);
	int result;

	if (s == net_socket6 && to->sa.sa_family == AF_INET6 && to->reply_ifindex)
		result = NET_SendIPv6Packet(s, length, data, to);
	else
		result = sendto(s, (const char *)data, length, 0, &to->sa, addrlen);

	if (result == SOCKET_ERROR)
	{
		int error = qerrno;
		if (net_ipv6_auto && s == net_socket6 && NET_IsRouteError(error))
			QRY_IPv6RouteError();
		NET_LogSendError(to, error);
	}
}

//=============================================================================

net_socket_t NET_UDP_OpenSocket(int family, const net_addr_t *local)
{
	net_socket_t s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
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

// UDP connect asks the kernel to select a route and source address without
// sending a packet. Only definite routing failures should suspend queries.
net_route_t NET_CheckIPv6Route(const net_addr_t *to)
{
	net_socket_t s;
	int error;

	if (!net_ipv6_auto)
		return NET_ROUTE_AVAILABLE;

	s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	if (s == INVALID_SOCKET)
		return NET_ROUTE_UNKNOWN;

	error = connect(s, &to->sa, sizeof(to->v6)) == SOCKET_ERROR ? qerrno : 0;
	closesocket(s);
	if (!error)
		return NET_ROUTE_AVAILABLE;
	return NET_IsRouteError(error) ? NET_ROUTE_MISSING : NET_ROUTE_UNKNOWN;
}

size_t NET_PollAdd(net_poll_t *poll, net_socket_t socket, short events)
{
	net_pollfd_t *fd;
	size_t index;

	if (socket == INVALID_SOCKET)
		return NET_POLL_NONE;

	if (poll->count == poll->capacity)
	{
		size_t capacity = poll->capacity ? poll->capacity * 2 : 128;
		if (capacity < poll->capacity || capacity > (size_t)-1 / sizeof(*fd))
			Sys_Error("NET_PollAdd: too many sockets");

		fd = realloc(poll->fds, capacity * sizeof(*fd));
		if (!fd)
			Sys_Error("NET_PollAdd: out of memory");
		poll->fds = fd;
		poll->capacity = capacity;
	}

	index = poll->count++;
	fd = &poll->fds[index];
	fd->fd = socket;
	fd->events = events;
	fd->revents = 0;
	return index;
}

int NET_PollWait(const net_poll_t *poll_set, int timeout_us)
{
	// Round up so a sub-millisecond deadline does not turn into a busy loop.
	int timeout_ms = (timeout_us + 999) / 1000;
	int result;
#ifdef _WIN32
	const int interrupted = WSAEINTR;
	result = WSAPoll(poll_set->fds, (ULONG)poll_set->count, timeout_ms);
#else
	const int interrupted = EINTR;
	result = poll(poll_set->fds, (nfds_t)poll_set->count, timeout_ms);
#endif

	if (result == SOCKET_ERROR)
	{
		int error = qerrno;
		if (error != interrupted)
			Sys_Printf("NET_PollWait: socket wait failed (%i)\n", error);
	}
	return result;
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

// Split a destination in place. IPv6 literals with a port use brackets.
qbool NET_SplitHostPort(char *host, const char **port)
{
	qbool bracketed = *host == '[';

	*port = NULL;
	if (bracketed)
	{
		char *end = strchr(host, ']');
		if (!end || (end[1] && end[1] != ':'))
			return false;
		*port = end[1] ? end + 2 : NULL;
		*end = 0;
		memmove(host, host + 1, end - host);
		if (!strchr(host, ':'))
			return false;
	}
	else
	{
		char *colon = strchr(host, ':');
		if (colon && !strchr(colon + 1, ':'))
		{
			*colon = 0;
			*port = colon + 1;
		}
	}

	return *host && !strpbrk(host, "[]");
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
void Netchan_OutOfBand(net_socket_t s, const net_addr_t *adr, int length, byte *data)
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
void Netchan_OutOfBandPrint(net_socket_t s, const net_addr_t *adr, const char *format, ...)
{
	char string[MAX_MSGLEN + PACKET_HEADER]; // string size should be somehow linked with Netchan_OutOfBand()
	va_list argptr;

	va_start(argptr, format);
	vsnprintf(string, sizeof (string), format, argptr);
	va_end(argptr);

	Netchan_OutOfBand(s, adr, strlen (string), (byte *) string);
}

//=============================================================================

static const char *NET_InitIPv6(const char *address, unsigned short listen_port)
{
	net_addr_t local;
	net_socket_t socket6;
	qbool wildcard;

	if (!listen_port)
	{
		net_addr_t ipv4;
		socklen_t address_size = sizeof(ipv4.v4);

		if (getsockname(net_socket, &ipv4.sa, &address_size) == SOCKET_ERROR)
			return "could not get the assigned IPv4 port";
		listen_port = NET_GetPort(&ipv4);
	}

	if (!NET_ParseNumericAddress(address, &local) || local.sa.sa_family != AF_INET6)
		return "invalid IPv6 bind address";
	NET_SetPort(&local, listen_port);
	socket6 = NET_UDP_OpenSocket(AF_INET6, &local);
	if (socket6 == INVALID_SOCKET)
		return "failed to initialize IPv6 socket";

	wildcard = IN6_IS_ADDR_UNSPECIFIED(&local.v6.sin6_addr);
	if (wildcard && !NET_EnableIPv6PacketInfo(socket6))
	{
		int error = qerrno;

		closesocket(socket6);
		Sys_Printf("NET_Init: could not enable IPv6 packet information: %i\n", error);
		return "could not enable IPv6 packet information";
	}

	net_socket6 = socket6;
	net_ipv6_pktinfo = wildcard;
	Sys_Printf("qwfwd: listening on [%s]:%u\n", address, (unsigned int)listen_port);
	return NULL;
}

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
	const char *ip6 = Cvar_Get("net_ip6", "auto", CVAR_NOSET)->string;

	net_ipv6_auto = !strcmp(ip6, "auto");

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

	if (net_ipv6_auto)
		ip6 = local.v4.sin_addr.s_addr == htonl(INADDR_ANY) ? "::" : "";
	if (*ip6)
	{
		const char *error = NET_InitIPv6(ip6, listen_port);

		if (error)
		{
			if (!net_ipv6_auto)
				Sys_Error("NET_Init: %s [%s]", error, ip6);
			Sys_Printf("qwfwd: IPv6 auto unavailable (%s), continuing with IPv4\n", error);
		}
	}

	// init the message buffer
	SZ_InitEx(&net_message, net_message_buffer, MSG_BUF_SIZE, false);

	Sys_DPrintf("UDP Initialized\n");
}

