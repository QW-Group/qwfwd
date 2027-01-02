#ifndef _QWFWD_H
#define _QWFWD_H

#ifdef __CYGWIN__
#undef  _WIN32 // qqshka: this way it compiled on my CYGWIN
#endif

#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/types.h>
#include <time.h>
#include <memory.h>
#include <string.h>

#ifdef __GNUC__
#define LittleLong(x) ({ typeof(x) _x = (x); _x = (((unsigned char *)&_x)[0]|(((unsigned char *)&_x)[1]<<8)|(((unsigned char *)&_x)[2]<<16)|(((unsigned char *)&_x)[3]<<24)); _x; })
#define LittleShort(x) ({ typeof(x) _x = (x); _x = (((unsigned char *)&_x)[0]|(((unsigned char *)&_x)[1]<<8)); _x; })
#else
#define LittleLong(x) (x)
#define LittleShort(x) (x)
#endif

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <conio.h>

	#if defined(_DEBUG) && defined(_MSC_VER)
// uncomment/comment it if you wish/unwish see leaked memory(if any) in output window under MSVC
//		#define _CRTDBG_MAP_ALLOC
		#ifdef _CRTDBG_MAP_ALLOC
			#include <stdlib.h>
			#include <crtdbg.h>
		#endif
	#endif

#define EWOULDBLOCK		WSAEWOULDBLOCK
#define EMSGSIZE		WSAEMSGSIZE
#define ECONNRESET		WSAECONNRESET
#define ECONNABORTED	WSAECONNABORTED
#define ECONNREFUSED	WSAECONNREFUSED
#define EADDRNOTAVAIL	WSAEADDRNOTAVAIL
#define EAFNOSUPPORT	WSAEAFNOSUPPORT

#define qerrno			WSAGetLastError()

	#ifdef _MSC_VER
		// Okay, so warnings are here to help... they're ugly though.
//		#pragma warning(disable: 4761)	// integral size mismatch in argument
		#pragma warning(disable: 4244)	// conversion from float to short
//		#pragma warning(disable: 4018)	// signed/unsigned mismatch
//		#pragma warning(disable: 4267)	// size_t -> int conversions
//		#pragma warning(disable: 4201)	// nonstandard extension used : nameless struct/union
//		#pragma warning(disable: 4100)	// unreferenced formal parameter
//		#pragma warning(disable: 4127)	// conditional expression is constant
//		#pragma warning(disable: 4706)	// assignment within conditional expression
	#endif

#else

#include <poll.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <stdarg.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <syslog.h>
#include <pthread.h>

#define ioctlsocket		ioctl
#define closesocket		close
#define qerrno			errno

#endif

#ifdef _WIN32
typedef SOCKET net_socket_t;
typedef WSAPOLLFD net_pollfd_t;
#define NET_POLL_READ POLLRDNORM
#define NET_POLL_WRITE POLLWRNORM
#else
typedef int net_socket_t;
typedef struct pollfd net_pollfd_t;
#define NET_POLL_READ POLLIN
#define NET_POLL_WRITE POLLOUT
#endif

typedef struct
{
	net_pollfd_t *fds;
	size_t count;
	size_t capacity;
} net_poll_t;

#define NET_POLL_NONE ((size_t)-1)

static inline short NET_PollEvents(const net_poll_t *poll, size_t index)
{
	return index == NET_POLL_NONE ? 0 : poll->fds[index].revents;
}

#ifndef INVALID_SOCKET
	#define INVALID_SOCKET -1
#endif

#ifndef SOCKET_ERROR
	#define SOCKET_ERROR -1
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
typedef int socklen_t;
#endif

typedef unsigned char byte;

#ifndef _WIN32
//stricmp is ansi, strcasecmp is unix.
	#define stricmp strcasecmp
	#define strnicmp strncasecmp
#endif

#ifndef STDIN
	#define STDIN 0
#endif

#ifndef STDOUT
	#define STDOUT 1
#endif

#ifndef __cplusplus
typedef enum {false, true} qbool;
#else
typedef int qbool;
extern "C" {
#endif

#define QWFWD_VERSION "qwfwd 1.40-dev"			// version, used in serverinfo.
#define QWFWD_VERSION_SHORT "1.40-dev"			// version, used in userinfo.
#define QWFWD_URL "https://github.com/QW-Group/qwfwd/"

#define QWFWD_DEFAULT_PORT 30000

#define QWFWD_DIR "qwfwd"

#define QWFWD_PRX_KEY "prx"

#define	MAX_INFO_STRING		1024
#define MAX_INFO_KEY 		64
#define MAX_PRX_HOST (MAX_INFO_KEY * 4)

typedef enum
{
	pr_qw,			// qw protocol
	pr_q3			// q3 protocol
} protocol_t;

typedef enum
{
	ps_drop,		// we should drop this peer soon
	ps_challenge,	// peer getting a challenge
	ps_connected	// peer fully connected
} peer_state_t;


typedef struct
{
	union
	{
		struct sockaddr sa;
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	};
	// Local reply source from the wildcard IPv6 listener, outside peer identity.
	struct in6_addr reply_ip6;
	unsigned int reply_ifindex;
} net_addr_t;

#define NET_ADDRSTRLEN 80

typedef struct peer
{
	time_t last;					// socket timeout helper
	double q3_disconnect_check;		// helper for q3 to guess disconnect
	time_t connect;					// connect helper
	int challenge;					// challenge num
	char userinfo[MAX_INFO_STRING]; // userinfo
	char name[MAX_INFO_KEY];		// name, extracted from userinfo
	char prx_host[MAX_PRX_HOST];		// requested hostname for the current route
	int top;
	int bottom;
	int userid;						// unique per proxy userid
	int qport;						// qport
	net_addr_t from;				// client addr
	net_addr_t to;					// remote addr
	net_socket_t client_socket;		// listener used to reach the client
	net_socket_t s;					// socket, used for connection to remote host
	size_t poll_index;
	struct pathprobe *probe;		// only during QW source port selection
	peer_state_t ps;				// peer state
	qbool connect_pending;			// pause the old route while resolving the new one
	protocol_t	proto;				// which protocol we use
	struct peer *next;				// next peer in linked list
} peer_t;

// used for passing params for thread
typedef struct fwd_params
{
	int port;
	char ip[64];
} fwd_params_t;

#define	MSG_BUF_SIZE		8192
#define MAX_MSGLEN 			1450

//=========================================

#define	QW_VERSION			"2.40"
#define	QW_PROTOCOL_VERSION	28

// out of band message id bytes

// M = master, S = server, C = client, A = any
// the second character will always be \n if the message isn't a single
// byte long (?? not true anymore?)

#define	S2C_CHALLENGE		'c'
#define	S2C_CONNECTION		'j'
#define	A2A_PING		'k'	// respond with an A2A_ACK
#define	A2A_ACK			'l'	// general acknowledgement without info
#define	A2A_NACK		'm'	// [+ comment] general failure
#define A2A_ECHO		'e'	// for echoing
#define	A2C_PRINT		'n'	// print a message on client

#define	S2M_HEARTBEAT		'a'	// + serverinfo + userlist + fraglist
#define	A2C_CLIENT_COMMAND	'B'	// + command line
#define	S2M_SHUTDOWN		'C'

// server to client
#define	svc_disconnect			2

// client to server
#define	clc_stringcmd			4		// [string] message

//=========================================

#include "cmd.h"
#include "cvar.h"

//
// main.c
//
typedef struct proxy_static_s
{
	qbool	initialized;				// Is proxy initialized?
	qbool	wanttoexit;
	char	info[MAX_INFO_STRING];		// Used by cvars which mirrored in serverinfo

	char	commandinput[512]; 			// Our console input buffer.
	int		inputlength; 				// How much data we have in the console buffer, after user presses enter the buffer is sent to the interpreter and this is set to 0.

	fwd_params_t params;				// this was stupid, but for backward compatibility we should keep it

} proxy_static_t;

extern proxy_static_t ps;

extern cvar_t *developer, *maxclients, *hostname;
extern cvar_t *hostport, *countrycode, *city, *coords;

//
// token.c
//

#define MAX_COM_TOKEN	1024
extern char		com_token[MAX_COM_TOKEN];

char			*COM_Parse (char *data);							// Parse a token out of a string
char			*COM_ParseToken (char *data, char *out, int outsize, const char *punctuation); // FTE token function

//
// fs.c
//

FILE			*FS_OpenFile(char *gamedir, char *filename, int *size);

// Open and load file in memory.
// may be used in two ways: 
// 1) user provide buffer, in this case "size" provides buffer size.
// 2) or function automatically allocate it, in this case need _FREE_ memory when it no more needed.
//
// in both cases after returning from function "size" will reflect actual data length.
char			*FS_ReadFile(char *gamedir, char *filename, char *buf, int *size);
void			FS_StripPathAndExtension(char *filepath);

// Return file extension with dot, or empty string if dot not found at all.
const char		*FS_FileExtension (const char *in);
// Absolute paths are prohibited.
qbool			FS_SafePath(const char *in);

//
// peer.c
//

extern	peer_t		*peers;

peer_t		*FWD_peer_by_addr(const net_addr_t *from);
peer_t		*FWD_peer_new(const net_addr_t *to, const net_addr_t *from, net_socket_t client_socket, const char *userinfo, int qport, protocol_t proto);
void		FWD_update_peers(void);

int			FWD_peers_count(void);
qbool			FWD_peers_full(void);

void		FWD_Init(void);
void		FWD_Shutdown(void);

//
// msg.c
//

typedef struct sizebuf_s
{
	qbool allowoverflow; // if false, do a Sys_Error
	qbool overflowed; // set to true if the buffer size failed
	byte *data;
	int maxsize;
	int cursize;
} sizebuf_t;

void		SZ_Clear (sizebuf_t *buf);
void		SZ_InitEx (sizebuf_t *buf, byte *data, const int length, qbool allowoverflow);
void		SZ_Init (sizebuf_t *buf, byte *data, const int length);
void		*SZ_GetSpace (sizebuf_t *buf, const int length);
void		SZ_Write (sizebuf_t *buf, const void *data, int length);
void		SZ_Print (sizebuf_t *buf, const char *data);

//============================================================================

void		MSG_BeginReading (void);
int			MSG_GetReadCount(void);
qbool		MSG_BadRead (void);
int			MSG_ReadChar (void);
int			MSG_ReadByte (void);
int			MSG_ReadShort (void);
int			MSG_ReadLong (void);
float		MSG_ReadFloat (void);
char		*MSG_ReadString (void);
char		*MSG_ReadStringLine (void);

void		MSG_WriteChar (sizebuf_t *sb, const int c);
void		MSG_WriteByte (sizebuf_t *sb, const int c);
void		MSG_WriteShort (sizebuf_t *sb, const int c);
void		MSG_WriteLong (sizebuf_t *sb, const int c);
void		MSG_WriteFloat (sizebuf_t *sb, const float f);
void		MSG_WriteString (sizebuf_t *sb, const char *s);

//
// sys.c
//

#ifdef _WIN32

// vc++ snprintf and vsnprintf are non-standard and not compatible with C99.
int			qsnprintf(char *str, size_t n, char const *fmt, ...);
int			qvsnprintf(char *buffer, size_t count, const char *format, va_list argptr);
#define		snprintf		qsnprintf
#define		vsnprintf		qvsnprintf

#endif

#if defined(__linux__) || defined(_WIN32) || defined(__CYGWIN__)

size_t			strlcpy (char *dst, const char *src, size_t siz);
size_t			strlcat (char *dst, const char *src, size_t siz);

#endif

void			Sys_Printf (char *fmt, ...);
void			Sys_DPrintf(char *fmt, ...);
void			Sys_Exit (int code);
void			Sys_Error (char *error, ...);

#ifdef _CRTDBG_MAP_ALLOC
//
// otherwise we see always sys.c and this is not really helpful...
//
// but it should not be issue since we just debug it.
#define			Sys_malloc(_xxx)	calloc(1, (_xxx))

#else

void			*Sys_malloc (size_t size);

#endif

char			*Sys_strdup (const char *src);
#define			Sys_free(ptr) if(ptr) { free(ptr); ptr = NULL; }

// qqshka - hmm, seems in C these are macros, i don't like macros,
// however this functions work incorrectly on unsigned types!!!
#undef max
#undef min

#ifndef min
double			min( double a, double b );
#define KTX_MIN
#endif

#ifndef max
double			max( double a, double b );
#define KTX_MAX
#endif

double			bound( double a, double b, double c );

// handle keyboard input
void			Sys_ReadSTDIN(proxy_static_t *cluster, qbool ready);

double			Sys_DoubleTime (void);

//
// net.c
//

typedef enum { NET_ROUTE_UNKNOWN, NET_ROUTE_MISSING, NET_ROUTE_AVAILABLE } net_route_t;

extern	cvar_t			*net_ip, *net_port;

extern	net_socket_t	net_socket;
extern	net_socket_t	net_socket6;
extern	net_addr_t		net_from;
extern	net_socket_t	net_from_socket;
extern	sizebuf_t		net_message;

int					NET_GetPacket(net_socket_t s, sizebuf_t *msg);
void				NET_FlushSendErrors(double now);
void				NET_SendPacket(net_socket_t s, int length, const void *data, const net_addr_t *to);
net_socket_t		NET_UDP_OpenSocket(int family, const net_addr_t *local);
net_route_t			NET_CheckIPv6Route(const net_addr_t *to);
size_t				NET_PollAdd(net_poll_t *poll, net_socket_t socket, short events);
int					NET_PollWait(const net_poll_t *poll, int timeout_us);
qbool				NET_ParseIPv4(const char *host, struct in_addr *address);
qbool				NET_SplitHostPort(char *host, const char **port);
qbool				NET_ParseNumericAddress(const char *host, net_addr_t *address);
void				NET_CopyAddress(net_addr_t *address, const struct sockaddr *source, size_t length);
unsigned short		NET_GetPort(const net_addr_t *address);
void				NET_SetPort(net_addr_t *address, unsigned short port);

char				*NET_BaseAdrToString (const net_addr_t *a, char *buf, size_t bufsize);
char				*NET_AdrToString (const net_addr_t *a, char *buf, size_t bufsize);

// return true if adresses equal
qbool				NET_CompareAddress(const net_addr_t *a, const net_addr_t *b);
// return true if adresses equal (does not compare ports)
qbool				NET_CompareBaseAddress(const net_addr_t *a, const net_addr_t *b);

void				Netchan_OutOfBand(net_socket_t s, const net_addr_t *adr, int length, byte *data);
void				Netchan_OutOfBandPrint(net_socket_t s, const net_addr_t *adr, const char *format, ...);

void				NET_Init(void);

//
// net_tcp.c
//

void				NET_TCP_Init(void);
void				NET_TCP_Shutdown(void);
int					NET_TCP_Poll(net_poll_t *poll, int timeout_us);
void				NET_TCP_Service(const net_poll_t *poll);

//
// dns.c
//

#define MAX_PRX_DNS_REQUESTS 64

typedef void (*net_dns_callback_t)(const net_addr_t *address, void *arg);

void				NET_DNS_Init(void);
void				NET_DNS_Shutdown(void);
void				NET_DNS_Frame(void);
// Replies are delivered on the main thread. A NULL address indicates failure.
qbool				NET_DNS_Resolve(const char *host, int family, net_dns_callback_t callback, void *arg);

//
// svc.c
//

qbool				SV_ConnectionlessPacket (void);
void				SVC_CancelConnectForRoute(peer_t *p);

//
// svc_tcp.c
//

typedef struct svc_tcp_response_s
{
	const byte *data;
	size_t size;
	void (*release)(struct svc_tcp_response_s *response);
} svc_tcp_response_t;

// Parses one complete command without its newline and returns a response
// reference, or NULL if the command is rejected.
svc_tcp_response_t	*SVC_TCP_Request(const char *request, size_t length, double now);
void				SVC_TCP_ReleaseResponse(svc_tcp_response_t *response);

//
// clc.c
//

qbool				CL_ConnectionlessPacket (peer_t *p);

//
// info.c
//

qbool				ValidateUserInfo (char *userinfo);
char				*Info_ValueForKey (const char *s, const char *const key, char *const buffer, size_t buffersize);
void				Info_RemoveKey (char *s, const char *key);
void				Info_SetValueForStarKey (char *s, const char *key, const char *value, int maxsize);
void				Info_SetValueForKey (char *s, const char *key, const char *value, unsigned int maxsize);
void				Info_Print (char *s);

// Do NOT use it unless you sure!!!
void				Info_SetValueForStarKeyEx (char *s, const char *key, const char *value, int maxsize, qbool max_info_key_check);
// Do NOT use it unless you sure!!!
void				Info_SetValueForKeyEx (char *s, const char *key, const char *value, unsigned int maxsize, qbool max_info_key_check);

//
// query.c
//

#define MAX_MASTERS 8
#define MAX_MASTER_ADDRESSES (2 * MAX_MASTERS) // one slot per family for each master
#define MAX_SV_FILTERS_PER_FAMILY 16
#define MAX_SV_FILTERS (2 * MAX_SV_FILTERS_PER_FAMILY)

#define MAX_SERVERS_IPV4 3200
#define MAX_SERVERS_IPV6 2048

#define QRY_PINGSTATUS_V2_VERSION 2
#define QRY_PINGSTATUS_V2_HEADER_SIZE 11
#define QRY_PINGSTATUS_V2_MAX_SIZE (QRY_PINGSTATUS_V2_HEADER_SIZE + MAX_SERVERS_IPV4 * 9 + MAX_SERVERS_IPV6 * 21)

void				QRY_Init(void);
void				QRY_Frame(double now);
void				QRY_IPv6RouteError(void);
int					QRY_ProbeTimeoutUs(int max_usec);
qbool				QRY_SV_ChallengeReply(void);
qbool				QRY_SV_PingReply(void);
qbool				QRY_IsExtendedMasterReply(const byte *packet, size_t length);
qbool				QRY_HandleMasterReply(void);
void				SVC_QRY_PingStatus(void);
svc_tcp_response_t	*QRY_DisabledPingStatusV2(void);
size_t				QRY_BuildPingStatusV2(byte *packet, double now);

//
// huff.c
//

void				Huff_EncryptPacket(sizebuf_t *msg, int offset);
void				Huff_DecryptPacket(sizebuf_t *msg, int offset);
void				Huff_CompressPacket(sizebuf_t *msg, int offset);
void				Huff_DecompressPacket(sizebuf_t *msg, int offset);
int					Huff_GetByte(byte *buffer, int *count);
void				Huff_EmitByte(int ch, byte *buffer, int *count);

//
// ban.c
//

// Init banning system.
void				Ban_Init(void);
// Periodically check is it time to remove some bans.
void				SV_CleanBansIPList(void);
// Return true if add is banned.
qbool				SV_IsBanned (const net_addr_t *addr);

// QW source port selection.
void PathProbe_Init(void);
void PathProbe_Clear(void);
qbool PathProbe_Start(peer_t *p);
void PathProbe_Cancel(peer_t *p);
int PathProbe_Poll(peer_t *p, net_poll_t *poll, int timeout_us);
void PathProbe_Service(peer_t *p, const net_poll_t *poll);

// Whitelist system.
void Whitelist_Init(void);
void Cmd_WhitelistPurge_f (void);
qbool SV_IsWhitelisted(const net_addr_t *addr);

#ifdef __cplusplus
}
#endif

#endif // _QWFWD_H
