/*
	query.c - query master/normal qw servers
*/

#include "qwfwd.h"
#include <stdint.h>

#ifdef _WIN32
#include <bcrypt.h>
#endif

#define QW_SERVER_PROBE_BATCHES_PER_SECOND 10
#define QW_SERVER_PROBE_INTERVAL (1.0 / QW_SERVER_PROBE_BATCHES_PER_SECOND)
#define QW_SERVER_PROBE_TARGET_SECONDS 20
#define QW_SERVER_PROBE_MIN_RATE 10
#define QW_SERVER_PROBE_MAX_RATE (5 * QW_SERVER_PROBE_BATCHES_PER_SECOND)
#define QW_SERVER_CHALLENGE_QUERY "\xff\xff\xff\xff" "getchallenge\n"
#define QW_SERVER_PING_QUERY "\xff\xff\xff\xffk\n"
#define QW_SERVER_MIN_PING_REQUEST_TIME 60 // seconds, minimal time interval allowed to sent ping, so we do not spam server too fast
#define QW_SERVER_CHALLENGE_INTERVAL (5 * 60) // seconds between successful protocol checks
#define QW_SERVER_CHALLENGE_RETRY 60 // seconds between attempts with no answer
#define QW_SERVER_CHALLENGE_TIMEOUT 10 // seconds to wait for a challenge reply
#define QW_SERVER_DEAD_TIME (60 * 60) // seconds, if we do not get reply from server in this time, guess server is DEAD


#define QW_MASTER_QUERY "c\n"
#define QW_MASTER_EXT_QUERY "\xff\xff\xff\xff" "getserversExt FTE-Quake 3 empty full ipv4 ipv6"
#define QW_MASTER_REPLY "\xff\xff\xff\xff" "d\n"
#define QW_MASTER_EXT_REPLY "\xff\xff\xff\xff" "getserversExtResponse"
#define QW_MASTER_QUERY_TIME (60 * 30) // seconds, how frequently we query masters
#define QW_MASTER_QUERY_TIME_SHORT 60 // seconds, how frequently we query master if we do not get reply from it yet
#define QW_MASTERS_FORCE_RE_INIT (60 * 60 * 24) // seconds, force re-init masters time to time, so we add proper masters if there was some ip/dns changes
#define QW_MASTER_HEARTBEAT_SECONDS (60 * 5) // seconds, frequency of heartbeat

#define QW_DEFAULT_MASTER_SERVERS "master.quake.world master.quakeservers.net"
#define QW_DEFAULT_MASTER_SERVER_PORT 27000

#define MAX_SERVERS_IPV4 3200
#define MAX_SERVERS_IPV6 2048
#define MAX_LEGACY_PINGSTATUS_SERVERS 512

#define PINGSTATUS_V2_REPLY "\xff\xff\xff\xff" "pingstatusResponse v2\n"
#define PINGSTATUS_V2_COOKIE "\xff\xff\xff\xff" "p2c"
#define PINGSTATUS_V2_RESTART "\xff\xff\xff\xff" "p2r"
#define PINGSTATUS_V2_SERVER_REQUEST_BIT UINT32_C(0x80000000)
#define PINGSTATUS_V2_COOKIE_PERIOD 30
#define PINGSTATUS_V2_HEADER_LEN ((sizeof(PINGSTATUS_V2_REPLY) - 1) + 4 + 8 + 2 + 2 + 2)
#define PINGSTATUS_V2_PACKET_LEN 1200
#define PINGSTATUS_V2_MAX_PARTS 64
#define PINGSTATUS_V2_REFRESH 5
#define PINGSTATUS_V2_LIFETIME 30
#define PINGSTATUS_V2_SNAPSHOTS (PINGSTATUS_V2_LIFETIME / PINGSTATUS_V2_REFRESH)
#define PINGSTATUS_V2_CONTROL_RATE 64
#define PINGSTATUS_V2_CONTROL_BURST 128
#define PINGSTATUS_V2_CONTROL_IP_RATE 16
#define PINGSTATUS_V2_CONTROL_IP_BURST 32
#define PINGSTATUS_V2_DATA_RATE 1024
#define PINGSTATUS_V2_DATA_BURST 4608
#define PINGSTATUS_V2_DATA_IP_RATE 256
#define PINGSTATUS_V2_DATA_IP_BURST 1152
#define PINGSTATUS_V2_QUOTA_IP_BUCKETS 256
#define PINGSTATUS_V2_QUOTA_IP_SLOTS 4

// IPv4 records are nine bytes, IPv6 records are 21, and an entry can leave
// at most 20 unused bytes at the end of a full part.
_Static_assert(MAX_SERVERS_IPV4 * 9 + MAX_SERVERS_IPV6 * 21 <= PINGSTATUS_V2_MAX_PARTS *
               (PINGSTATUS_V2_PACKET_LEN - PINGSTATUS_V2_HEADER_LEN - 20),
               "pingstatus v2 needs room for every discovered server");

#define QW_DEFAULT_SV_FILTER "127.0.0.1" // some masters provide unusable servers, filter them.

static cvar_t *masters_query;
static cvar_t *masters_heartbeat;
static cvar_t *masters_list;
static cvar_t *masters_filter_servers;

// master state enum
typedef enum
{
	ms_unknown,		// unknown state
	ms_used			// this slot used in masters_t struct
} master_state_t;

// single master struct
typedef struct master
{
	master_state_t			state;		// master state
	time_t					next_query;	// next time when query master server
	time_t					next_extended_retry; // Extra getserversExt retry time, or zero when none is pending.
	time_t					next_heartbeat;
	net_addr_t		addr;		// master addr
} master_t;

// all masters in one struct
typedef struct masters
{
	time_t					init_time;				// this is used to periodical re-init initiation

	int						heartbeat_sequence;		// heartbeat sequence number

	master_t				master[MAX_MASTER_ADDRESSES];
} masters_t;

// single server struct
typedef struct server
{
	net_addr_t		addr;			// addr

	qbool					qw_confirmed;	// QuakeWorld support confirmed by a challenge reply.
	qbool					reply;			// true if we get reply after ping packet was sent,
											// reset to false each time we sent packet
	double					ping_sent_at;	// Last RTT ping send time, or zero before the first ping.
	double					next_challenge_at; // Earliest time to send the next protocol check.
	double					challenge_deadline; // Time by which a pending reply must arrive, or zero when idle.
	double					last_seen_at;	// discovery time or most recent response
	int						ping;			// ping to that server in milliseconds

	struct server			*next;			// next server in linked list
} server_t;

static int sv_count[2]; // IPv4 and IPv6 have independent discovery limits.
static server_t *servers;
static server_t *probe_cursor;	// Next candidate in the round-robin scan.
static double next_probe_batch;	// Earliest time to send another batch.
static int probe_fraction;	// Remainder of the per-second rate divided over batches.
static masters_t masters;

typedef struct
{
	byte packet[PINGSTATUS_V2_PACKET_LEN];
	int length;
	unsigned entries;
} pingstatus_part_t;

typedef struct
{
	uint64_t id;
	double created;
	unsigned count;
	pingstatus_part_t parts[PINGSTATUS_V2_MAX_PARTS];
} pingstatus_snapshot_t;

static pingstatus_snapshot_t pingstatus_snapshots[PINGSTATUS_V2_SNAPSHOTS];
static unsigned pingstatus_current;
static uint64_t pingstatus_next_id;
static qbool pingstatus_masters_query;

typedef struct
{
	uint64_t hash;
	double next;
} pingstatus_ip_quota_t;

typedef struct
{
	unsigned rate, burst;
	unsigned ip_rate, ip_burst;
	double next;
	pingstatus_ip_quota_t ips[PINGSTATUS_V2_QUOTA_IP_BUCKETS][PINGSTATUS_V2_QUOTA_IP_SLOTS];
} pingstatus_quota_t;

static pingstatus_quota_t pingstatus_control_quota = {
	.rate = PINGSTATUS_V2_CONTROL_RATE, .burst = PINGSTATUS_V2_CONTROL_BURST,
	.ip_rate = PINGSTATUS_V2_CONTROL_IP_RATE, .ip_burst = PINGSTATUS_V2_CONTROL_IP_BURST
};
static pingstatus_quota_t pingstatus_data_quota = {
	.rate = PINGSTATUS_V2_DATA_RATE, .burst = PINGSTATUS_V2_DATA_BURST,
	.ip_rate = PINGSTATUS_V2_DATA_IP_RATE, .ip_burst = PINGSTATUS_V2_DATA_IP_BURST
};

typedef struct
{
	cvar_t *source;
	int family;
	char *next;
	unsigned int generation;
	int count;
	int pending;
	int outstanding; // Includes requests from earlier configurations.
} qry_lookup_t;

typedef qbool (*qry_add_address_t)(const char *name, net_addr_t *addr);

typedef struct
{
	qry_lookup_t *list;
	unsigned int generation;
	qry_add_address_t add;
	unsigned short port;
	char name[];
} qry_request_t;

static qry_lookup_t master_lookup = {.family = AF_INET};
static qry_lookup_t master6_lookup = {.family = AF_INET6};
static qry_lookup_t filter_lookup[2] = {{.family = AF_INET}, {.family = AF_INET6}};
static net_addr_t server_filters[2][MAX_SV_FILTERS_PER_FAMILY];
static qbool filters_reloading;

static void QRY_ResetLookup(qry_lookup_t *list)
{
	list->next = list->source->string;
	list->generation++;
	list->count = list->pending = 0;
}

static void QRY_LookupReply(const net_addr_t *address, void *arg)
{
	qry_request_t *request = arg;
	qry_lookup_t *list = request->list;

	list->outstanding--;

	// Commands can change the cvar before QRY_Frame observes the change.
	if (!ps.wanttoexit && list->generation == request->generation && !list->source->modified &&
			(list->source == masters_filter_servers || !masters_query->modified))
	{
		list->pending--;
		if (address && address->sa.sa_family == list->family)
		{
			net_addr_t addr = *address;
			NET_SetPort(&addr, request->port);
			if (request->add(request->name, &addr))
				list->count++;
		}
		else if (list->family == AF_INET)
		{
			Sys_Printf("%s: could not resolve IPv4 address for %s\n", list->source->name, request->name);
		}
	}

	Sys_free(request);
}

static void QRY_LookupNames(qry_lookup_t *list, int limit, unsigned short default_port, qry_add_address_t add)
{
	while (list->next && list->count + list->pending < limit)
	{
		net_addr_t addr = {0};
		qry_request_t *request;
		char host[1024];
		const char *service;
		char *next = COM_Parse(list->next);
		unsigned short port;

		if (!next)
		{
			list->next = NULL;
			return;
		}

		strlcpy(host, com_token, sizeof(host));
		if (!NET_SplitHostPort(host, &service))
		{
			if (list->family == AF_INET)
				Sys_Printf("%s: invalid address %s\n", list->source->name, com_token);
			list->next = next;
			continue;
		}

		port = default_port;
		if (default_port && service)
		{
			long number = strtol(service, NULL, 10);

			if (number > 0 && number <= 65535)
				port = (unsigned short)number;
		}

		if (NET_ParseNumericAddress(host, &addr))
		{
			NET_SetPort(&addr, port);
			if (addr.sa.sa_family == list->family && add(com_token, &addr))
				list->count++;
		}
		else
		{
			if (list->outstanding == limit)
				return;

			request = Sys_malloc(sizeof(*request) + strlen(com_token) + 1);
			request->list = list;
			request->generation = list->generation;
			request->add = add;
			request->port = port;
			strcpy(request->name, com_token);
			if (!NET_DNS_Resolve(host, list->family, QRY_LookupReply, request))
			{
				Sys_free(request);
				return; // The shared resolver is full. Retry this name on the next frame.
			}
			list->pending++;
			list->outstanding++;
		}
		list->next = next;
	}

	if (list->count == limit)
	{
		if (list->next && COM_Parse(list->next))
			Sys_Printf("%s: limit of %d addresses reached\n", list->source->name, limit);
		list->next = NULL;
	}
}

static master_t	*QRY_Master_ByAddr(net_addr_t *addr)
{
	int						i;
	master_t				*m;

	for (i = 0, m = masters.master; i < MAX_MASTER_ADDRESSES; i++, m++)
	{
		if (m->state != ms_used)
			continue; // master slot unused

		if (NET_CompareAddress(addr, &m->addr))
			return m;
	}

	return NULL;
}

static qbool QRY_AddMaster(const char *master, net_addr_t *addr)
{
	int i;
	master_t *m;

	if (QRY_Master_ByAddr(addr))
	{
		Sys_Printf("failed to add master server: %s - already added!\n", master);
		return false;
	}

	for (i = 0, m = masters.master; i < MAX_MASTER_ADDRESSES; i++, m++)
	{
		if (m->state == ms_used)
			continue; // master slot used

		memset(m, 0, sizeof(*m)); // reset data in slot

		m->state = ms_used;
		m->addr = *addr;

		Sys_Printf("master server added: %s\n", master);
		return true;
	}

	Sys_Printf("failed to add master server: %s\n", master);
	return false;
}

static void QRY_Cmd_Heartbeat_f(void)
{
	int i;

	for (i = 0; i < MAX_MASTER_ADDRESSES; i++)
		masters.master[i].next_heartbeat = 0;
}

// clear masters
static void QRY_MastersInit(void)
{
	memset(&masters, 0, sizeof(masters));
	masters.init_time = time(NULL);
}

static void QRY_UpdateMasters(void)
{
	// for fix issues with DNS and such force masters re-init time to time
	if (time(NULL) - masters.init_time > QW_MASTERS_FORCE_RE_INIT)
	{
		Sys_DPrintf("forcing masters re-init\n");
		masters_list->modified = true;
	}

	if (masters_list->modified || masters_query->modified)
	{
		QRY_MastersInit();
		QRY_ResetLookup(&master_lookup);
		QRY_ResetLookup(&master6_lookup);
		masters_list->modified = masters_query->modified = false;
	}

	QRY_LookupNames(&master_lookup, MAX_MASTERS, QW_DEFAULT_MASTER_SERVER_PORT, QRY_AddMaster);
	if (net_socket6 != INVALID_SOCKET)
		QRY_LookupNames(&master6_lookup, MAX_MASTERS, QW_DEFAULT_MASTER_SERVER_PORT, QRY_AddMaster);
}

// query master servers
static void QRY_QueryMasters(void)
{
	int			i;
	master_t	*m;
	time_t		current_time = time(NULL);
	char		buf[NET_ADDRSTRLEN];

	// Query only after the current filter list has finished resolving.
	if (!masters_query->integer || filters_reloading)
		return;

	for (i = 0, m = masters.master; i < MAX_MASTER_ADDRESSES; i++, m++)
	{
		int socket_fd;
		qbool query_due = current_time > m->next_query;
		qbool retry_due = m->next_extended_retry && current_time > m->next_extended_retry;

		if (m->state != ms_used || (!query_due && !retry_due))
			continue;

		socket_fd = m->addr.sa.sa_family == AF_INET6 ? net_socket6 : net_socket;
		if (socket_fd == INVALID_SOCKET)
			continue;

		Sys_DPrintf("query master: %s\n", NET_AdrToString(&m->addr, buf, sizeof(buf)));
		m->next_extended_retry = 0;
		if (query_due)
		{
			m->next_query = current_time + QW_MASTER_QUERY_TIME_SHORT;
			if (m->addr.sa.sa_family == AF_INET)
			{
				NET_SendPacket(socket_fd, sizeof(QW_MASTER_QUERY), QW_MASTER_QUERY, &m->addr);
				// A legacy reply can defer the regular poll while the extended reply is still missing.
				m->next_extended_retry = m->next_query;
			}
		}
		NET_SendPacket(socket_fd, sizeof(QW_MASTER_EXT_QUERY) - 1, QW_MASTER_EXT_QUERY, &m->addr);
	}
}

// heartbeat master servers.
// send a message to the master every few minutes.
static void QRY_HeartbeatMasters(void)
{
	char		string[128];
	int			i, len = 0;
	master_t	*m;
	time_t		current_time = time(NULL);
	char		buf[NET_ADDRSTRLEN];

	// do we need heartbeat masters?
	if (!masters_heartbeat->integer)
		return;

	for (i = 0, m = masters.master; i < MAX_MASTER_ADDRESSES; i++, m++)
	{
		int socket_fd;

		if (m->state != ms_used || current_time < m->next_heartbeat)
			continue;

		socket_fd = m->addr.sa.sa_family == AF_INET6 ? net_socket6 : net_socket;
		if (socket_fd == INVALID_SOCKET)
			continue;

		if (!len)
		{
			masters.heartbeat_sequence++;
			snprintf(string, sizeof(string), "%c\n%i\n%i\n", S2M_HEARTBEAT, masters.heartbeat_sequence, FWD_peers_count());
			len = strlen(string);
			if (developer->integer > 1)
				Sys_DPrintf("heartbeat:\n%s\n", string);
		}

		Sys_DPrintf("heartbeat master: %s\n", NET_AdrToString(&m->addr, buf, sizeof(buf)));
		NET_SendPacket(socket_fd, len, string, &m->addr);
		m->next_heartbeat = current_time + QW_MASTER_HEARTBEAT_SECONDS;
	}
}

static void QRY_SV_Add(net_addr_t *addr);

static qbool QRY_ParseMasterAddresses(const byte *packet, size_t remaining, qbool extended)
{
	static const char end_marker[] = "\\EOT\0\0"; // Allow up to three trailing zero bytes.
	qbool has_address = false;

	for (int index = 0; remaining; index++)
	{
		net_addr_t addr = {0};
		qbool ipv6 = extended && *packet == '/';
		size_t ip_size = ipv6 ? sizeof(addr.v6.sin6_addr) : sizeof(addr.v4.sin_addr);
		size_t port_size = sizeof(addr.v4.sin_port);

		if (extended)
		{
			if (remaining >= sizeof("\\EOT") - 1 && remaining <= sizeof(end_marker) &&
			    !memcmp(packet, end_marker, remaining))
				return true;
			if (!ipv6 && *packet != '\\')
				return false;
			packet++;
			remaining--;
		}
		if (remaining < ip_size + port_size)
			return !extended;

		if (ipv6)
		{
			addr.v6.sin6_family = AF_INET6;
			memcpy(&addr.v6.sin6_addr, packet, ip_size);
			memcpy(&addr.v6.sin6_port, packet + ip_size, port_size);
		}
		else
		{
			addr.v4.sin_family = AF_INET;
			memcpy(&addr.v4.sin_addr, packet, ip_size);
			memcpy(&addr.v4.sin_port, packet + ip_size, port_size);
		}
		packet += ip_size + port_size;
		remaining -= ip_size + port_size;

		if (developer->integer > 1)
		{
			char buf[NET_ADDRSTRLEN];
			Sys_DPrintf("SERVER: %4d %s\n", index, NET_AdrToString(&addr, buf, sizeof(buf)));
		}

		if (!extended || NET_GetPort(&addr))
		{
			QRY_SV_Add(&addr);
			has_address = true;
		}
	}
	return !extended || has_address;
}

qbool QRY_IsExtendedMasterReply(const byte *packet, size_t length)
{
	return length >= sizeof(QW_MASTER_EXT_REPLY) - 1 &&
	       !memcmp(packet, QW_MASTER_EXT_REPLY, sizeof(QW_MASTER_EXT_REPLY) - 1);
}

qbool QRY_HandleMasterReply(void)
{
	const byte *packet = net_message.data;
	size_t length = net_message.cursize;
	size_t header_size;
	master_t *m;
	qbool extended;
	char buf[NET_ADDRSTRLEN];

	if (QRY_IsExtendedMasterReply(packet, length))
	{
		extended = true;
		header_size = sizeof(QW_MASTER_EXT_REPLY) - 1;
	}
	else if (net_from.sa.sa_family == AF_INET && length >= sizeof(QW_MASTER_REPLY) - 1 &&
	         !memcmp(packet, QW_MASTER_REPLY, sizeof(QW_MASTER_REPLY) - 1))
	{
		extended = false;
		header_size = sizeof(QW_MASTER_REPLY) - 1;
	}
	else
		return false;

	// A config change can arrive before QRY_Frame starts reloading filters.
	if (!masters_query->integer || filters_reloading || masters_filter_servers->modified || masters_list->modified)
	{
		Sys_DPrintf("master server reply ignored\n");
		return true;
	}

	m = QRY_Master_ByAddr(&net_from);
	if (!m)
	{
		Sys_Printf("Reply from not registered master server\n");
		return true;
	}

	Sys_DPrintf("master server reply from %s (%d bytes)\n",
	            NET_AdrToString(&net_from, buf, sizeof(buf)), net_message.cursize);
	if (!QRY_ParseMasterAddresses(packet + header_size, length - header_size, extended))
	{
		Sys_DPrintf("incomplete or malformed extended master reply\n");
		return true;
	}

	m->next_query = time(NULL) + QW_MASTER_QUERY_TIME;
	if (extended)
		m->next_extended_retry = 0;
	return true;
}

//========================================

static qbool QRY_FL_Filtered(net_addr_t *addr); // forward reference

static server_t *QRY_SV_ByAddr(net_addr_t *addr)
{
	server_t	*sv;

	for (sv = servers; sv; sv = sv->next)
		if (NET_CompareAddress(addr, &sv->addr))
			return sv;

	return NULL;
}

static void QRY_SV_Add(net_addr_t *addr)
{
	server_t *sv = QRY_SV_ByAddr(addr);
	const qbool ipv6 = addr->sa.sa_family == AF_INET6;
	int *count = &sv_count[ipv6];

	if (!sv)
	{
		if (*count >= (ipv6 ? MAX_SERVERS_IPV6 : MAX_SERVERS_IPV4))
			return;

		if (QRY_FL_Filtered(addr))
		{
			char buf[NET_ADDRSTRLEN];
			Sys_DPrintf("filtered: %s\n", NET_AdrToString(addr, buf, sizeof(buf)));
			return;
		}

		sv = Sys_malloc(sizeof(*sv));
		sv->addr = *addr;
		sv->ping = 0xFFFF; // mark as unreachable
		sv->last_seen_at = Sys_DoubleTime();
		sv->next = servers;
		servers = sv;
		(*count)++;
	}
	else if (ipv6 && net_socket6 == INVALID_SOCKET)
		sv->last_seen_at = Sys_DoubleTime();
}

// free server data, perform unlink if requested
static void QRY_SV_free(server_t *sv, qbool unlink)
{
	if (!sv)
		return;

	if (unlink)
	{
		server_t *next, *prev, *current;

		prev = NULL;
		current = servers;

		for ( ; current; )
		{
			next = current->next;

			if (sv == current)
			{
				if (prev)
					prev->next = next;
				else
					servers = next;

				break;
			}

			prev = current;
			current = next;
		}
	}

	if (probe_cursor == sv)
		probe_cursor = sv->next;

	// free all data related to server
	sv_count[sv->addr.sa.sa_family == AF_INET6]--;
	Sys_free(sv);
}

static qbool QRY_SV_ChallengeExpired(const server_t *sv, double current)
{
	return sv->challenge_deadline && current >= sv->challenge_deadline;
}

static qbool QRY_SV_IsVisible(const server_t *sv, double current)
{
	return sv->qw_confirmed && !QRY_SV_ChallengeExpired(sv, current);
}

static qbool QRY_SV_ProbeServer(server_t *sv, double current)
{
	int socket_fd;
	double last_check;

	if (QRY_SV_ChallengeExpired(sv, current))
	{
		sv->challenge_deadline = 0;
		sv->qw_confirmed = false;
		sv->reply = false;
		sv->ping = 0xFFFF;
	}

	socket_fd = sv->addr.sa.sa_family == AF_INET6 ? net_socket6 : net_socket;
	last_check = socket_fd == INVALID_SOCKET || !sv->qw_confirmed ? current : sv->ping_sent_at;

	// check for dead server
	if (!sv->reply && last_check - sv->last_seen_at > QW_SERVER_DEAD_TIME)
	{
		char buf[NET_ADDRSTRLEN];
		Sys_DPrintf("dead -> %s\n", NET_AdrToString(&sv->addr, buf, sizeof(buf)));

		QRY_SV_free(sv, true); // remove damn server, however master server may add it back...
		return false;
	}

	if (socket_fd == INVALID_SOCKET)
		return false;

	// Give a due protocol check this turn's probe without changing the RTT timer.
	if (current >= sv->next_challenge_at)
	{
		sv->next_challenge_at = current + QW_SERVER_CHALLENGE_RETRY;
		sv->challenge_deadline = current + QW_SERVER_CHALLENGE_TIMEOUT;
		NET_SendPacket(socket_fd, sizeof(QW_SERVER_CHALLENGE_QUERY) - 1, QW_SERVER_CHALLENGE_QUERY, &sv->addr);
		return true;
	}

	if (!sv->qw_confirmed || (sv->ping_sent_at && current - sv->ping_sent_at < QW_SERVER_MIN_PING_REQUEST_TIME))
		return false;

	sv->ping_sent_at = current;
	sv->reply = false; // reset reply flag

	NET_SendPacket(socket_fd, sizeof(QW_SERVER_PING_QUERY) - 1, QW_SERVER_PING_QUERY, &sv->addr);
	return true;
}

static int QRY_SV_AvailableCount(void)
{
	return (net_socket != INVALID_SOCKET ? sv_count[0] : 0) +
	       (net_socket6 != INVALID_SOCKET ? sv_count[1] : 0);
}

int QRY_ProbeTimeoutUs(int max_usec)
{
	double remaining_usec;

	if (!masters_query->integer || !QRY_SV_AvailableCount())
		return max_usec;

	remaining_usec = (next_probe_batch - Sys_DoubleTime()) * 1000000.0;
	if (remaining_usec <= 0)
		return 0;
	if (remaining_usec >= max_usec)
		return max_usec;
	return (int)remaining_usec + 1; // Round up to avoid waking early.
}

static void QRY_SV_ProbeServers(void)
{
	int rate, budget;
	int remaining = sv_count[0] + sv_count[1];

	if (!masters_query->integer || !remaining || Sys_DoubleTime() < next_probe_batch)
		return;

	rate = (QRY_SV_AvailableCount() + QW_SERVER_PROBE_TARGET_SECONDS - 1) / QW_SERVER_PROBE_TARGET_SECONDS;
	rate = (int)bound(QW_SERVER_PROBE_MIN_RATE, rate, QW_SERVER_PROBE_MAX_RATE);
	// Carry the fractional share only. Unused sends do not accumulate.
	probe_fraction += rate;
	budget = probe_fraction / QW_SERVER_PROBE_BATCHES_PER_SECOND;
	probe_fraction %= QW_SERVER_PROBE_BATCHES_PER_SECOND;

	while (budget && remaining-- && servers)
	{
		server_t *sv = probe_cursor ? probe_cursor : servers;
		probe_cursor = sv->next;
		if (QRY_SV_ProbeServer(sv, Sys_DoubleTime()))
			budget--;
	}

	// Leave the full interval after the last send, even after a delayed frame.
	next_probe_batch = Sys_DoubleTime() + QW_SERVER_PROBE_INTERVAL;
}

qbool QRY_SV_ChallengeReply(void)
{
	const byte *first, *cursor, *end;
	server_t *sv;
	char buf[NET_ADDRSTRLEN];
	double current;

	if (!masters_query->integer || net_message.cursize < 6 || net_message.data[4] != S2C_CHALLENGE)
		return false;

	end = net_message.data + net_message.cursize;
	first = net_message.data + 5;
	if (*first == '-')
		first++;
	for (cursor = first; cursor < end && *cursor >= '0' && *cursor <= '9'; cursor++)
		;
	// The decimal challenge can end at the datagram boundary, at a newline,
	// or at a NUL before the server's binary protocol extensions.
	if (cursor == first || (cursor != end && *cursor != '\0' && (*cursor != '\n' || cursor + 1 != end)))
		return false;

	sv = QRY_SV_ByAddr(&net_from);
	current = Sys_DoubleTime();
	if (!sv || !sv->challenge_deadline || QRY_SV_ChallengeExpired(sv, current))
		return false;

	if (!sv->qw_confirmed)
		sv->ping_sent_at = 0; // Measure the first RTT at the next opportunity.
	sv->qw_confirmed = true;
	sv->challenge_deadline = 0;
	sv->next_challenge_at = current + QW_SERVER_CHALLENGE_INTERVAL;
	sv->last_seen_at = current;
	Sys_DPrintf("QuakeWorld server confirmed: %s\n", NET_AdrToString(&sv->addr, buf, sizeof(buf)));
	return true;
}

qbool QRY_SV_PingReply(void)
{
	server_t *sv;
	double current, ping;

	// ignore server ping reply since we do not query masters and can't keep server list up2date
	if (!masters_query->integer)
	{
		Sys_DPrintf("server reply ignored\n");
		return false;
	}

	sv = QRY_SV_ByAddr(&net_from);
	if (!sv || !sv->qw_confirmed || !sv->ping_sent_at)
		return false;

	current = Sys_DoubleTime();
	ping = current - sv->ping_sent_at;
	sv->ping = (int)max(0, 1000.0 * ping);
	sv->last_seen_at = current;
	sv->reply = true;
	return true;
}

void SVC_QRY_PingStatus(void)
{
	static sizebuf_t buf; // static  - so it not allocated each time
	static byte		buf_data[MSG_BUF_SIZE]; // static  - so it not allocated each time

	server_t		*sv;

	SZ_InitEx(&buf, buf_data, sizeof(buf_data), true);

	MSG_WriteLong(&buf, -1);	// -1 sequence means out of band
	MSG_WriteChar(&buf, A2C_PRINT);

	// if we does not query masters then we can't proved reliable info, so do not send servers list
	if (masters_query->integer)
	{
		// New discoveries are prepended. Skip the entries that would not fit in
		// the former IPv4 list, leaving the legacy reply order intact.
		int skip = sv_count[0] - MAX_LEGACY_PINGSTATUS_SERVERS;

		for (sv = servers; sv; sv = sv->next)
		{
			if (sv->addr.sa.sa_family != AF_INET)
				continue;
			if (skip > 0)
			{
				skip--;
				continue;
			}

			MSG_WriteLong(&buf, *(int *)&sv->addr.v4.sin_addr);
			MSG_WriteShort(&buf, (short)ntohs(sv->addr.v4.sin_port));
			MSG_WriteShort(&buf, (short)sv->ping);
		}
	}

	if (buf.overflowed)
	{
		Sys_Printf("SVC_QRY_PingStatus: overflow\n");
		return; // overflowed
	}

	// send the datagram
	NET_SendPacket(net_from_socket, buf.cursize, buf.data, &net_from);
}

static byte *QRY_PingStatusWriteNumber(byte *out, uint64_t value, unsigned width)
{
	for (unsigned i = width; i > 0; i--)
	{
		out[i - 1] = (byte)value;
		value >>= 8;
	}
	return out + width;
}

static pingstatus_snapshot_t *QRY_PingStatusSnapshot(double now)
{
	pingstatus_snapshot_t *snapshot = &pingstatus_snapshots[pingstatus_current];
	pingstatus_part_t *part;
	const server_t *sv;

	if (snapshot->id && now - snapshot->created < PINGSTATUS_V2_REFRESH)
		return snapshot;

	pingstatus_current = (pingstatus_current + 1) % PINGSTATUS_V2_SNAPSHOTS;
	snapshot = &pingstatus_snapshots[pingstatus_current];
	if (!pingstatus_next_id)
	{
#ifdef _WIN32
		uint32_t process_id = GetCurrentProcessId();
#else
		uint32_t process_id = (uint32_t)getpid();
#endif
		pingstatus_next_id = ((uint64_t)time(NULL) << 32) | process_id;
	}
	snapshot->id = ++pingstatus_next_id;
	snapshot->created = now;
	snapshot->count = 1;
	part = &snapshot->parts[0];
	part->length = PINGSTATUS_V2_HEADER_LEN;
	part->entries = 0;

	for (sv = masters_query->integer ? servers : NULL; sv; sv = sv->next)
	{
		qbool ipv6 = sv->addr.sa.sa_family == AF_INET6;
		unsigned address_length = ipv6 ? 16 : 4;
		const void *address = ipv6 ? (const void *)&sv->addr.v6.sin6_addr : (const void *)&sv->addr.v4.sin_addr;
		byte *entry;
		unsigned ping;

		if (!QRY_SV_IsVisible(sv, now))
			continue;
		if (part->length + 5 + address_length > PINGSTATUS_V2_PACKET_LEN)
		{
			part = &snapshot->parts[snapshot->count++];
			part->length = PINGSTATUS_V2_HEADER_LEN;
			part->entries = 0;
		}

		entry = part->packet + part->length;
		*entry++ = ipv6 ? 6 : 4;
		memcpy(entry, address, address_length);
		entry = QRY_PingStatusWriteNumber(entry + address_length, NET_GetPort(&sv->addr), 2);
		ping = sv->ping == 0xffff ? 0xffff : (unsigned)min(sv->ping, 0xfffe);
		QRY_PingStatusWriteNumber(entry, ping, 2);
		part->length += 5 + address_length;
		part->entries++;
	}

	return snapshot;
}

static void QRY_PingStatusSendPart(pingstatus_snapshot_t *snapshot, unsigned index, uint32_t request_id)
{
	pingstatus_part_t *part = &snapshot->parts[index];
	byte *out = part->packet + sizeof(PINGSTATUS_V2_REPLY) - 1;

	memcpy(part->packet, PINGSTATUS_V2_REPLY, sizeof(PINGSTATUS_V2_REPLY) - 1);
	out = QRY_PingStatusWriteNumber(out, request_id, 4);
	out = QRY_PingStatusWriteNumber(out, snapshot->id, 8);
	out = QRY_PingStatusWriteNumber(out, index + 1, 2);
	out = QRY_PingStatusWriteNumber(out, snapshot->count, 2);
	QRY_PingStatusWriteNumber(out, part->entries, 2);
	NET_SendPacket(net_from_socket, part->length, part->packet, &net_from);
}

static qbool QRY_PingStatusIsHex(const char *text, size_t width)
{
	return strlen(text) == width && strspn(text, "0123456789abcdefABCDEF") == width;
}

static pingstatus_snapshot_t *QRY_PingStatusFindSnapshot(uint64_t id, double now)
{
	for (unsigned i = 0; i < PINGSTATUS_V2_SNAPSHOTS; i++)
	{
		pingstatus_snapshot_t *snapshot = &pingstatus_snapshots[i];

		if (id == snapshot->id && now - snapshot->created < PINGSTATUS_V2_LIFETIME)
			return snapshot;
	}
	return NULL;
}

static uint64_t QRY_PingStatusReadLE(const byte *data, size_t count)
{
	uint64_t value = 0;

	for (size_t i = 0; i < count; i++)
		value |= (uint64_t)data[i] << (8 * i);
	return value;
}

static uint64_t QRY_PingStatusRotate(uint64_t value, unsigned shift)
{
	return (value << shift) | (value >> (64 - shift));
}

static void QRY_PingStatusSipRound(uint64_t v[4])
{
	v[0] += v[1];
	v[1] = QRY_PingStatusRotate(v[1], 13) ^ v[0];
	v[0] = QRY_PingStatusRotate(v[0], 32);
	v[2] += v[3];
	v[3] = QRY_PingStatusRotate(v[3], 16) ^ v[2];
	v[0] += v[3];
	v[3] = QRY_PingStatusRotate(v[3], 21) ^ v[0];
	v[2] += v[1];
	v[1] = QRY_PingStatusRotate(v[1], 17) ^ v[2];
	v[2] = QRY_PingStatusRotate(v[2], 32);
}

// SipHash-2-4, https://github.com/veorq/SipHash
static uint64_t QRY_PingStatusMAC(const byte key[16], const byte *data, size_t length)
{
	uint64_t k0 = QRY_PingStatusReadLE(key, 8);
	uint64_t k1 = QRY_PingStatusReadLE(key + 8, 8);
	uint64_t v[4] = {UINT64_C(0x736f6d6570736575) ^ k0, UINT64_C(0x646f72616e646f6d) ^ k1,
	                 UINT64_C(0x6c7967656e657261) ^ k0, UINT64_C(0x7465646279746573) ^ k1};
	uint64_t tail = (uint64_t)length << 56;

	while (length >= 8)
	{
		uint64_t word = QRY_PingStatusReadLE(data, 8);
		v[3] ^= word;
		QRY_PingStatusSipRound(v);
		QRY_PingStatusSipRound(v);
		v[0] ^= word;
		data += 8;
		length -= 8;
	}

	tail |= QRY_PingStatusReadLE(data, length);
	v[3] ^= tail;
	QRY_PingStatusSipRound(v);
	QRY_PingStatusSipRound(v);
	v[0] ^= tail;
	v[2] ^= 0xff;
	for (unsigned i = 0; i < 4; i++)
		QRY_PingStatusSipRound(v);
	return v[0] ^ v[1] ^ v[2] ^ v[3];
}

static const byte *QRY_PingStatusCookieKey(void)
{
	static byte key[16];
	static qbool tried, ready;

	if (!tried)
	{
		tried = true;
#ifdef _WIN32
		ready = BCryptGenRandom(NULL, key, sizeof(key), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
		FILE *random = fopen("/dev/urandom", "rb");
		if (random)
		{
			ready = fread(key, 1, sizeof(key), random) == sizeof(key);
			fclose(random);
		}
#endif
		if (!ready)
			Sys_Printf("pingstatus v2: could not initialize the cookie key\n");
	}
	return ready ? key : NULL;
}

static void QRY_PingStatusIP(byte ip[17])
{
	qbool ipv6 = net_from.sa.sa_family == AF_INET6;

	ip[0] = ipv6 ? 6 : 4;
	if (ipv6)
		memcpy(ip + 1, &net_from.v6.sin6_addr, sizeof(net_from.v6.sin6_addr));
	else
	{
		memset(ip + 1, 0, 16);
		memcpy(ip + 1, &net_from.v4.sin_addr, sizeof(net_from.v4.sin_addr));
	}
}

static uint64_t QRY_PingStatusCookie(const byte key[16], uint32_t request_id, uint64_t period)
{
	// Family, IP (zero-padded for IPv4), scope, port, request ID, period.
	byte input[1 + 16 + 4 + 2 + 4 + 8];
	qbool ipv6 = net_from.sa.sa_family == AF_INET6;
	byte *out = input + 17;

	QRY_PingStatusIP(input);
	out = QRY_PingStatusWriteNumber(out, ipv6 ? net_from.v6.sin6_scope_id : 0, 4);
	out = QRY_PingStatusWriteNumber(out, NET_GetPort(&net_from), 2);
	out = QRY_PingStatusWriteNumber(out, request_id, 4);
	QRY_PingStatusWriteNumber(out, period, 8);
	return QRY_PingStatusMAC(key, input, sizeof(input));
}

static qbool QRY_PingStatusTakeQuota(pingstatus_quota_t *quota, const byte key[16], double now, unsigned packets)
{
	// Each datagram advances the quota's clock. Its lead over now is the burst already spent.
	double global_next = max(quota->next, now) + (double)packets / quota->rate;
	double ip_next;
	byte ip[17];
	uint64_t hash;
	pingstatus_ip_quota_t *slots, *entry = NULL, *available = NULL;

	if (global_next - now > (double)quota->burst / quota->rate)
		return false;

	QRY_PingStatusIP(ip);
	hash = QRY_PingStatusMAC(key, ip, sizeof(ip));
	slots = quota->ips[hash % PINGSTATUS_V2_QUOTA_IP_BUCKETS];
	for (unsigned i = 0; i < PINGSTATUS_V2_QUOTA_IP_SLOTS; i++)
	{
		if (slots[i].hash == hash)
		{
			entry = &slots[i];
			break;
		}
		// Reuse a slot only after its full burst has replenished.
		if (slots[i].next <= now)
			available = &slots[i];
	}
	if (!entry)
		entry = available;
	if (!entry)
		return false;

	ip_next = max(entry->next, now) + (double)packets / quota->ip_rate;
	if (ip_next - now > (double)quota->ip_burst / quota->ip_rate)
		return false;

	// An IP over quota must not spend the shared quota.
	entry->hash = hash;
	entry->next = ip_next;
	quota->next = global_next;
	return true;
}

static void QRY_PingStatusSendControl(const byte key[16], double now, qbool restart, uint32_t request_id, uint64_t cookie)
{
	const size_t header_size = sizeof(PINGSTATUS_V2_COOKIE) - 1;
	byte packet[sizeof(PINGSTATUS_V2_COOKIE) - 1 + 2 * (4 + 8)];
	const int length = restart ? sizeof(packet) : header_size + 4 + 8;
	byte *out = packet + header_size;

	// An unverified request can only receive this small, non-amplifying reply.
	if (net_message.cursize < length)
		return;
	if (!QRY_PingStatusTakeQuota(&pingstatus_control_quota, key, now, 1))
		return;

	memcpy(packet, restart ? PINGSTATUS_V2_RESTART : PINGSTATUS_V2_COOKIE, header_size);
	out = QRY_PingStatusWriteNumber(out, request_id, 4);
	out = QRY_PingStatusWriteNumber(out, cookie, 8);
	if (restart)
	{
		// Keep server-selected IDs separate from the client's counter.
		uint32_t new_id = (request_id + UINT32_C(1)) | PINGSTATUS_V2_SERVER_REQUEST_BIT;
		uint64_t new_cookie = QRY_PingStatusCookie(key, new_id, (uint64_t)now / PINGSTATUS_V2_COOKIE_PERIOD);

		out = QRY_PingStatusWriteNumber(out, new_id, 4);
		QRY_PingStatusWriteNumber(out, new_cookie, 8);
	}
	NET_SendPacket(net_from_socket, length, packet, &net_from);
}

void SVC_QRY_PingStatusV2(void)
{
	int argc = Cmd_Argc();
	const char *operation = Cmd_Argv(2);
	qbool initial = argc == 3 && QRY_PingStatusIsHex(operation, 8);
	qbool retry = argc == 7 && !strcmp(operation, "retry");
	const char *request = Cmd_Argv(3);
	const char *token = Cmd_Argv(argc - 1);
	const byte *key;
	pingstatus_snapshot_t *snapshot;
	double now = Sys_DoubleTime();
	uint64_t period = (uint64_t)now / PINGSTATUS_V2_COOKIE_PERIOD;
	uint64_t cookie, client_cookie, snapshot_id = 0, parts = UINT64_MAX;
	uint32_t request_id;
	unsigned packets;
	qbool query_enabled = masters_query->integer != 0;

	if (!initial && ((!retry && (argc != 5 || strcmp(operation, "fetch"))) ||
	                 !QRY_PingStatusIsHex(request, 8) || !QRY_PingStatusIsHex(token, 16)))
		return;

	if (retry)
	{
		const char *id = Cmd_Argv(4);
		const char *mask = Cmd_Argv(5);

		if (!QRY_PingStatusIsHex(id, 16) || !QRY_PingStatusIsHex(mask, 16))
			return;
		snapshot_id = strtoull(id, NULL, 16);
		parts = strtoull(mask, NULL, 16);
		if (!snapshot_id || !parts)
			return;
	}

	key = QRY_PingStatusCookieKey();
	if (!key)
		return;
	request_id = (uint32_t)strtoul(initial ? operation : request, NULL, 16);
	cookie = QRY_PingStatusCookie(key, request_id, period);
	if (initial)
	{
		QRY_PingStatusSendControl(key, now, false, request_id, cookie);
		return;
	}

	client_cookie = strtoull(token, NULL, 16);
	if (client_cookie != cookie &&
	    (!period || client_cookie != QRY_PingStatusCookie(key, request_id, period - 1)))
	{
		QRY_PingStatusSendControl(key, now, true, request_id, client_cookie);
		return;
	}

	if (pingstatus_masters_query != query_enabled)
	{
		pingstatus_masters_query = query_enabled;
		for (unsigned i = 0; i < PINGSTATUS_V2_SNAPSHOTS; i++)
			pingstatus_snapshots[i].id = 0;
	}

	if (retry)
	{
		snapshot = QRY_PingStatusFindSnapshot(snapshot_id, now);
		if (!snapshot)
		{
			QRY_PingStatusSendControl(key, now, true, request_id, client_cookie);
			return;
		}
		if (snapshot->count < 64 && (parts >> snapshot->count))
			return;
		packets = 0;
		for (uint64_t selected = parts; selected; selected &= selected - 1)
			packets++;
	}
	else
	{
		snapshot = QRY_PingStatusSnapshot(now);
		packets = snapshot->count;
	}

	if (!QRY_PingStatusTakeQuota(&pingstatus_data_quota, key, now, packets))
		return;

	for (unsigned i = 0; i < snapshot->count; i++)
		if (parts & (UINT64_C(1) << i))
			QRY_PingStatusSendPart(snapshot, i, request_id);
}

//==============================================
// server filters.
// _FL_ stands for filter.

static qbool QRY_FL_Filtered(net_addr_t *addr)
{
	int family_index = addr->sa.sa_family == AF_INET6;
	int i;

	for (i = 0; i < filter_lookup[family_index].count; i++)
		if (NET_CompareBaseAddress(addr, &server_filters[family_index][i]))
			return true;

	return false;
}

static void QRY_FL_RemoveServers(net_addr_t *addr)
{
	server_t *sv, *next;

	for (sv = servers; sv; sv = next)
	{
		next = sv->next;
		if (NET_CompareBaseAddress(addr, &sv->addr))
		{
			char buf[NET_ADDRSTRLEN];
			Sys_DPrintf("filtered: %s\n", NET_AdrToString(&sv->addr, buf, sizeof(buf)));
			QRY_SV_free(sv, true);
		}
	}
}

static qbool QRY_FL_AddFilter(const char *filter, net_addr_t *addr)
{
	int family_index = addr->sa.sa_family == AF_INET6;

	if (QRY_FL_Filtered(addr))
	{
		Sys_Printf("failed to add server filter: %s - already added!\n", filter);
		return false;
	}

	server_filters[family_index][filter_lookup[family_index].count] = *addr;
	QRY_FL_RemoveServers(addr);
	Sys_Printf("server filter added: %s\n", filter);
	return true;
}

// check if "masters_filter_servers" cvar changed and do appropriate action
static void QRY_FL_Update(void)
{
	if (masters_filter_servers->modified)
	{
		for (int i = 0; i < 2; i++)
			QRY_ResetLookup(&filter_lookup[i]);
		masters_filter_servers->modified = false;
		filters_reloading = true;
	}

	if (!filters_reloading)
		return;

	filters_reloading = false;
	for (int i = 0; i < 2; i++)
	{
		qry_lookup_t *list = &filter_lookup[i];
		QRY_LookupNames(list, MAX_SV_FILTERS_PER_FAMILY, 0, QRY_FL_AddFilter);
		if (list->next || list->pending)
			filters_reloading = true;
	}
}

//==============================================

static void QRY_Cmd_SvList_f(void)
{
	server_t	*sv;
	int idx;
	double current = Sys_DoubleTime();
	const int address_width = sizeof("xxx.xxx.xxx.xxx:xxxxx") - 1;
	char ipport[NET_ADDRSTRLEN];

	Sys_Printf("=== server list ===\n");
	Sys_Printf("### %-*s ping\n", address_width, "address");
	Sys_Printf("--------------------------------------\n");

	for (idx = 1, sv = servers; sv; sv = sv->next)
	{
		if (!QRY_SV_IsVisible(sv, current))
			continue;
		Sys_Printf("%3d %-*s %d\n",
			idx, address_width, NET_AdrToString(&sv->addr, ipport, sizeof(ipport)), (int)sv->ping);
		idx++;
	}

	Sys_Printf("--------------------------------------\n");
	Sys_Printf("%d servers\n", idx-1);
}

//==============================================

void QRY_Frame(void)
{
	QRY_FL_Update();					// update server filters
	QRY_UpdateMasters();			// update master servers
	QRY_QueryMasters();				// request time to time server list from masters
	QRY_HeartbeatMasters();			// send heartbeat to masters time to time
	QRY_SV_ProbeServers();
}

//==============================================

void QRY_Init(void)
{
	masters_query		= Cvar_Get("masters_query",		"1", 0);
	masters_heartbeat	= Cvar_Get("masters_heartbeat",	"1", 0);
	masters_list		= Cvar_Get("masters",			QW_DEFAULT_MASTER_SERVERS, 0);
	masters_filter_servers = Cvar_Get("masters_filter_servers",	QW_DEFAULT_SV_FILTER, 0);

	master_lookup.source = master6_lookup.source = masters_list;
	filter_lookup[0].source = filter_lookup[1].source = masters_filter_servers;

	Cmd_AddCommand("svlist", QRY_Cmd_SvList_f);
	Cmd_AddCommand("heartbeat", QRY_Cmd_Heartbeat_f);

	// clear masters
	QRY_MastersInit();
}
