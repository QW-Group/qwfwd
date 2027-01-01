/*
	query.c - query master/normal qw servers
*/

#include "qwfwd.h"

#define QW_IPV6_ROUTE_RETRY 60
#define QW_IPV6_ROUTE_MAX_RETRY (60 * 60)
#define QW_IPV6_ROUTE_SERVER_SAMPLES 4
#define QW_SERVER_PROBE_BATCHES_PER_SECOND 10
#define QW_SERVER_PROBE_INTERVAL (1.0 / QW_SERVER_PROBE_BATCHES_PER_SECOND)
#define QW_SERVER_PROBE_TARGET_SECONDS 20
#define QW_SERVER_PROBE_MIN_RATE 10
#define QW_SERVER_PROBE_MAX_RATE 300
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

#define MAX_LEGACY_PINGSTATUS_SERVERS 512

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
static double startup_probe_until;	// End of the initial two-probe budget.
static int probe_fraction;	// Remainder of the per-second rate divided over batches.
static masters_t masters;
static server_t *route_cursor;
static qbool route_check_pending;
static double next_route_check;
static int route_retry;
static net_socket_t query_socket6 = INVALID_SOCKET; // May be paused independently of the listener.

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

static void QRY_ResetIPv6RouteCheck(void)
{
	route_check_pending = true;
	next_route_check = 0;
	route_retry = QW_IPV6_ROUTE_RETRY;
}

// The healthy path needs no periodic route checks. A failed IPv6 send
// requests a new one, subject to the cooldown for partial route failures.
void QRY_IPv6RouteError(void)
{
	route_check_pending = true;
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
		if (addr->sa.sa_family == AF_INET6)
			QRY_ResetIPv6RouteCheck();

		Sys_Printf("master server added: %s\n", master);
		return true;
	}

	Sys_Printf("failed to add master server: %s\n", master);
	return false;
}

static void QRY_Cmd_Heartbeat_f(void)
{
	int i;

	QRY_ResetIPv6RouteCheck();

	for (i = 0; i < MAX_MASTER_ADDRESSES; i++)
		masters.master[i].next_heartbeat = 0;
}

// clear masters
static void QRY_MastersInit(void)
{
	memset(&masters, 0, sizeof(masters));
	masters.init_time = time(NULL);
	QRY_ResetIPv6RouteCheck();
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

// Try the configured IPv6 masters and a bounded sample of discovered
// servers. One usable route is enough to keep IPv6 queries running.
static net_route_t QRY_CheckIPv6Route(void)
{
	const net_addr_t *sample[QW_IPV6_ROUTE_SERVER_SAMPLES];
	net_route_t fallback = NET_ROUTE_MISSING;
	int samples = 0, remaining = sv_count[0] + sv_count[1];

	for (int i = 0; i < MAX_MASTER_ADDRESSES; i++)
	{
		const master_t *m = &masters.master[i];
		if (m->state == ms_used && m->addr.sa.sa_family == AF_INET6)
		{
			net_route_t result = NET_CheckIPv6Route(&m->addr);
			if (result == NET_ROUTE_AVAILABLE)
				return result;
			if (result == NET_ROUTE_UNKNOWN)
				fallback = result;
		}
	}

	// Rotate between retries and count multiple ports on one host only once.
	if (!masters_query->integer || !sv_count[1])
		return fallback;

	while (remaining-- && samples < QW_IPV6_ROUTE_SERVER_SAMPLES)
	{
		server_t *sv = route_cursor ? route_cursor : servers;
		int i;

		route_cursor = sv->next;
		if (sv->addr.sa.sa_family != AF_INET6)
			continue;
		for (i = 0; i < samples; i++)
			if (NET_CompareBaseAddress(sample[i], &sv->addr))
				break;
		if (i == samples)
		{
			net_route_t result = NET_CheckIPv6Route(&sv->addr);
			if (result == NET_ROUTE_AVAILABLE)
				return result;
			if (result == NET_ROUTE_UNKNOWN)
				fallback = result;
			sample[samples++] = &sv->addr;
		}
	}
	return fallback;
}

static void QRY_UpdateIPv6Route(double now)
{
	net_route_t result;
	qbool available;

	if (!route_check_pending || now < next_route_check || net_socket6 == INVALID_SOCKET ||
	    (!masters_query->integer && !masters_heartbeat->integer) ||
	    (!master6_lookup.count && !(masters_query->integer && sv_count[1])))
		return;

	result = QRY_CheckIPv6Route();
	if (result == NET_ROUTE_UNKNOWN)
	{
		next_route_check = now + QW_IPV6_ROUTE_RETRY;
		return;
	}

	available = result == NET_ROUTE_AVAILABLE;
	route_check_pending = !available;
	if (available)
		route_retry = QW_IPV6_ROUTE_RETRY;
	next_route_check = now + route_retry;
	if (!available)
		route_retry = min(route_retry * 2, QW_IPV6_ROUTE_MAX_RETRY);

	if (available == (query_socket6 != INVALID_SOCKET))
		return;

	query_socket6 = available ? net_socket6 : INVALID_SOCKET;
	Sys_Printf(available ? "IPv6: outbound route restored, resuming IPv6 queries and heartbeats\n"
	                     : "IPv6: no outbound route, suspending IPv6 queries and heartbeats\n");

	// Do not advertise stale measurements or age out the list on recovery.
	for (server_t *sv = servers; sv; sv = sv->next)
	{
		if (sv->addr.sa.sa_family != AF_INET6)
			continue;

		sv->last_seen_at = now;
		sv->qw_confirmed = sv->reply = false;
		sv->next_challenge_at = sv->challenge_deadline = 0;
		sv->ping = 0xffff;
	}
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
		net_socket_t socket_fd;
		qbool query_due = current_time > m->next_query;
		qbool retry_due = m->next_extended_retry && current_time > m->next_extended_retry;

		if (m->state != ms_used || (!query_due && !retry_due))
			continue;

		socket_fd = m->addr.sa.sa_family == AF_INET6 ? query_socket6 : net_socket;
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
		net_socket_t socket_fd;

		if (m->state != ms_used || current_time < m->next_heartbeat)
			continue;

		socket_fd = m->addr.sa.sa_family == AF_INET6 ? query_socket6 : net_socket;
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
	else if (ipv6 && query_socket6 == INVALID_SOCKET)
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

	if (route_cursor == sv)
		route_cursor = sv->next;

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
	net_socket_t socket_fd;
	double last_check;

	if (QRY_SV_ChallengeExpired(sv, current))
	{
		sv->challenge_deadline = 0;
		sv->qw_confirmed = false;
		sv->reply = false;
		sv->ping = 0xFFFF;
	}

	socket_fd = sv->addr.sa.sa_family == AF_INET6 ? query_socket6 : net_socket;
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
	       (query_socket6 != INVALID_SOCKET ? sv_count[1] : 0);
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

static void QRY_SV_ProbeServers(double now)
{
	int rate, budget;
	int remaining = sv_count[0] + sv_count[1];
	int probes = QRY_SV_AvailableCount();

	if (!masters_query->integer || !probes || now < next_probe_batch)
		return;

	if (!startup_probe_until)
		startup_probe_until = now + QW_SERVER_PROBE_TARGET_SECONDS;
	// Count each address twice at startup to collect initial RTTs sooner.
	if (now < startup_probe_until)
		probes *= 2;

	rate = (probes + QW_SERVER_PROBE_TARGET_SECONDS - 1) / QW_SERVER_PROBE_TARGET_SECONDS;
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

// TCP reply header: magic, version, big-endian payload length and entry count.
static const byte pingstatus_v2_empty[QRY_PINGSTATUS_V2_HEADER_SIZE] = {'Q', 'W', 'P', 'S', QRY_PINGSTATUS_V2_VERSION};

svc_tcp_response_t *QRY_DisabledPingStatusV2(void)
{
	static svc_tcp_response_t response = {
		.data = pingstatus_v2_empty,
		.size = sizeof(pingstatus_v2_empty),
	};

	return masters_query->integer ? NULL : &response;
}

size_t QRY_BuildPingStatusV2(byte *packet, double now)
{
	const server_t *sv;
	byte *out = packet + QRY_PINGSTATUS_V2_HEADER_SIZE;
	unsigned int entries = 0;
	unsigned long payload_size;

	for (sv = masters_query->integer ? servers : NULL; sv; sv = sv->next)
	{
		qbool ipv6 = sv->addr.sa.sa_family == AF_INET6;
		size_t address_size = ipv6 ? 16 : 4;
		const void *address = ipv6 ? (const void *)&sv->addr.v6.sin6_addr : (const void *)&sv->addr.v4.sin_addr;
		unsigned int port = NET_GetPort(&sv->addr);
		unsigned int ping = sv->ping == 0xffff ? 0xffff : min(sv->ping, 0xfffe);

		if (!QRY_SV_IsVisible(sv, now))
			continue;

		*out++ = ipv6 ? 6 : 4;
		memcpy(out, address, address_size);
		out += address_size;
		*out++ = port >> 8;
		*out++ = port & 0xff;
		*out++ = ping >> 8;
		*out++ = ping & 0xff;
		entries++;
	}

	payload_size = out - packet - QRY_PINGSTATUS_V2_HEADER_SIZE;
	memcpy(packet, pingstatus_v2_empty, sizeof(pingstatus_v2_empty));
	packet[5] = (byte)(payload_size >> 24);
	packet[6] = (byte)(payload_size >> 16);
	packet[7] = (byte)(payload_size >> 8);
	packet[8] = (byte)payload_size;
	packet[9] = entries >> 8;
	packet[10] = entries & 0xff;
	return out - packet;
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

void QRY_Frame(double now)
{
	QRY_FL_Update();					// update server filters
	QRY_UpdateMasters();			// update master servers
	QRY_UpdateIPv6Route(now);
	QRY_QueryMasters();				// request time to time server list from masters
	QRY_HeartbeatMasters();			// send heartbeat to masters time to time
	QRY_SV_ProbeServers(now);
}

//==============================================

void QRY_Init(void)
{
	query_socket6 = net_socket6;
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
