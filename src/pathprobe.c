/*
 * QuakeWorld source port selection. Different UDP source ports can take
 * different routes to the same server; measure several and keep the fastest.
 * The peer owns its original socket until selection succeeds.
 */
#include "qwfwd.h"

#define MAX_TARGETS 1024
#define MAX_CANDIDATES 500
#define MAX_ACTIVE 4096		// candidates across all connections; main.c raises RLIMIT_NOFILE
#define SAMPLES 3
#define HISTORY 65536		// upper bound for sv_pathprobe_global_pps
#define HOST_SLOTS 1024
#define GRACE_SECONDS 0.025

typedef struct
{
	net_socket_t socket;
	size_t poll_index;
	double sent, min_rtt;
	int replies;
} candidate_t;

struct pathprobe
{
	double deadline;
	int count;
	candidate_t ports[MAX_CANDIDATES];
};

static cvar_t *enabled, *port_count, *delay_ms, *host_pps, *global_pps;
static net_addr_t targets[MAX_TARGETS];
static int target_count, active;

// Pings sent in the last second, oldest first, kept across reconnects and
// config reloads. Each destination IP (all ports together) hashes to a slot
// holding its count, so a check costs no scan. A shared slot only makes the
// per-host limit stricter.
static struct
{
	double time;
	unsigned short slot;
} history[HISTORY];
static int history_head, history_count;
static int host_sent[HOST_SLOTS];

// An empty list allows every destination the forwarding rules allow.
static qbool Allowed(const net_addr_t *to)
{
	int i;

	if (enabled->integer != 1)
		return false;
	if (!target_count)
		return true;
	for (i = 0; i < target_count; i++)
		if (NET_CompareAddress(to, &targets[i]))
			return true;
	return false;
}

static void AddTarget(void)
{
	net_addr_t addr;
	char host[NET_ADDRSTRLEN];
	const char *port;
	unsigned long number;
	int i;

	if (Cmd_Argc() != 2 || strlcpy(host, Cmd_Argv(1), sizeof(host)) >= sizeof(host) ||
	    !NET_SplitHostPort(host, &port) || !port || !*port ||
	    strspn(port, "0123456789") != strlen(port) ||
	    !(number = strtoul(port, NULL, 10)) || number > 65535 ||
	    !NET_ParseNumericAddress(host, &addr))
	{
		Sys_Printf("usage: pathprobe_add <IPv4:port or [IPv6]:port>\n");
		return;
	}

	NET_SetPort(&addr, (unsigned short)number);
	for (i = 0; i < target_count; i++)
		if (NET_CompareAddress(&addr, &targets[i]))
			return;
	if (target_count == MAX_TARGETS)
	{
		Sys_Printf("pathprobe_add: too many targets\n");
		return;
	}
	targets[target_count++] = addr;
}

void PathProbe_Clear(void)
{
	target_count = 0;
}

void PathProbe_Init(void)
{
	enabled = Cvar_Get("sv_pathprobe_enable", "1", 0);
	port_count = Cvar_Get("sv_pathprobe_count", "256", 0);
	delay_ms = Cvar_Get("sv_pathprobe_delay", "1000", 0);
	host_pps = Cvar_Get("sv_pathprobe_host_pps", "8192", 0);
	global_pps = Cvar_Get("sv_pathprobe_global_pps", "32768", 0);
	Cmd_AddCommand("pathprobe_add", AddTarget);
	Cmd_AddCommand("pathprobe_clear", PathProbe_Clear);
	PathProbe_Clear();
}

static unsigned short HostSlot(const net_addr_t *to)
{
	const unsigned char *b;
	size_t i, n;
	unsigned int h = 2166136261u;

	if (to->sa.sa_family == AF_INET6)
	{
		b = (const unsigned char *)&to->v6.sin6_addr;
		n = sizeof(to->v6.sin6_addr);
	}
	else
	{
		b = (const unsigned char *)&to->v4.sin_addr;
		n = sizeof(to->v4.sin_addr);
	}
	for (i = 0; i < n; i++)
		h = (h ^ b[i]) * 16777619u;
	return (unsigned short)(h % HOST_SLOTS);
}

// Pings this destination may still get in the current rolling second.
static int Budget(const net_addr_t *to, double now)
{
	int global = (int)bound(1, global_pps->integer, HISTORY);
	int host = (int)bound(1, host_pps->integer, global);

	while (history_count && now - history[history_head].time >= 1.0)
	{
		host_sent[history[history_head].slot]--;
		history_head = (history_head + 1) % HISTORY;
		history_count--;
	}
	global -= history_count;
	host -= host_sent[HostSlot(to)];
	host = host < global ? host : global;
	return host > 0 ? host : 0;
}

static qbool SendSample(peer_t *p, candidate_t *c)
{
	static const char ping[] = "\xff\xff\xff\xff" "ping\n";
	double now = Sys_DoubleTime();
	int i;

	if (now >= p->probe->deadline || Budget(&p->to, now) == 0)
		return false;

	i = (history_head + history_count++) % HISTORY;
	history[i].time = now;
	history[i].slot = HostSlot(&p->to);
	host_sent[history[i].slot]++;

	c->sent = now;
	NET_SendPacket(c->socket, sizeof(ping) - 1, ping, &p->to);
	return true;
}

void PathProbe_Cancel(peer_t *p)
{
	struct pathprobe *probe = p->probe;
	int i;

	if (!probe)
		return;
	for (i = 0; i < probe->count; i++)
		if (probe->ports[i].socket != p->s)
			closesocket(probe->ports[i].socket);
	active -= probe->count;
	Sys_free(p->probe);
}

qbool PathProbe_Start(peer_t *p)
{
	char value[MAX_INFO_KEY], drain[MSG_BUF_SIZE];
	int count = port_count->integer, delay = delay_ms->integer;
	struct pathprobe *probe;
	double now;

	// On unless the client opts out with "setinfo pathprobe 0".
	Info_ValueForKey(p->userinfo, "pathprobe", value, sizeof(value));
	if (!strcmp(value, "0") || !Allowed(&p->to))
	{
		PathProbe_Cancel(p);
		return false;
	}
	if (p->probe)
		return true; // Duplicate connect, keep the original deadline.

	if (count < 1)
		count = 1;
	if (count > MAX_CANDIDATES)
		count = MAX_CANDIDATES;
	if (delay <= 0)
		delay = 1000;
	if (delay > 10000)
		delay = 10000;

	// Players joining at once share the limits: later ones get fewer ports
	// rather than none.
	now = Sys_DoubleTime();
	if (count > MAX_ACTIVE - active)
		count = MAX_ACTIVE - active;
	if (count > Budget(&p->to, now) / SAMPLES)
		count = Budget(&p->to, now) / SAMPLES;
	if (count < 1)
		return false;

	p->probe = probe = Sys_malloc(sizeof(*probe));
	p->poll_index = NET_POLL_NONE;
	probe->deadline = now + delay / 1000.0;

	// Do not overwrite the listener's net_message or net_from on reconnect.
	while (Sys_DoubleTime() < probe->deadline && recvfrom(p->s, drain, sizeof(drain), 0, NULL, NULL) >= 0)
		;

	while (probe->count < count)
	{
		candidate_t *c = &probe->ports[probe->count];
		c->socket = probe->count ? NET_UDP_OpenSocket(p->to.sa.sa_family, NULL) : p->s;
		if (c->socket == INVALID_SOCKET)
			break;
		c->poll_index = NET_POLL_NONE;
		probe->count++;
		active++;
		if (!SendSample(p, c))
		{
			PathProbe_Cancel(p);
			return false;
		}
	}
	return true;
}

int PathProbe_Poll(peer_t *p, net_poll_t *poll, int timeout_us)
{
	struct pathprobe *probe = p->probe;
	double remaining;
	int i;

	// A pending DNS lookup may be cancelled while reading the listener.
	// Invalidate old indices even when we skip the sockets this pass.
	for (i = 0; i < probe->count; i++)
	{
		candidate_t *c = &probe->ports[i];
		c->poll_index = p->connect_pending ? NET_POLL_NONE : NET_PollAdd(poll, c->socket, NET_POLL_READ);
	}
	if (p->connect_pending)
		return timeout_us;
	remaining = (probe->deadline - Sys_DoubleTime()) * 1000000.0;
	if (remaining <= 0 || !Allowed(&p->to))
		return 0;
	return remaining < timeout_us ? (int)remaining + 1 : timeout_us;
}

static void Finish(peer_t *p, const candidate_t *best)
{
	if (best)
	{
		net_addr_t local = {0};
		socklen_t len = sizeof(local);
		char port[16] = "unknown";

		p->s = best->socket;
		if (!getsockname(p->s, &local.sa, &len))
			snprintf(port, sizeof(port), "%u", (unsigned)NET_GetPort(&local));
		Netchan_OutOfBandPrint(p->client_socket, &p->from,
			"%c[qwfwd] Source port %s: min proxy-server RTT %.2f ms (%d/%d replies, %d ports)\n",
			A2C_PRINT, port, best->min_rtt * 1000.0, best->replies, SAMPLES, p->probe->count);
	}

	PathProbe_Cancel(p);
	p->connect = 0;
	Netchan_OutOfBandPrint(p->client_socket, &p->from, "%c", S2C_CONNECTION);
}

void PathProbe_Service(peer_t *p, const net_poll_t *poll)
{
	struct pathprobe *probe = p->probe;
	const candidate_t *best = NULL;
	int i, complete = 0;

	if (p->connect_pending)
		return;
	if (SV_IsBanned(&p->to) || !SV_IsWhitelisted(&p->to))
	{
		p->ps = ps_drop;
		return;
	}
	if (!Allowed(&p->to))
	{
		Finish(p, NULL);
		return;
	}

	for (i = 0; i < probe->count; i++)
	{
		candidate_t *c = &probe->ports[i];
		short events = NET_PollEvents(poll, c->poll_index);
		qbool replied = false;

		if (events & POLLNVAL)
		{
			p->ps = ps_drop;
			return;
		}

		// At most one sample per batch. Drain queued duplicates before
		// timing another request, and never count an ACK past the deadline.
		if (events & (NET_POLL_READ | POLLERR))
		{
			while (Sys_DoubleTime() < probe->deadline && NET_GetPacket(c->socket, &net_message))
			{
				double now = Sys_DoubleTime();
				double rtt = now - c->sent;

				if (replied || c->replies == SAMPLES || now >= probe->deadline ||
				    net_message.cursize != 1 || net_message.data[0] != A2A_ACK ||
				    !NET_CompareAddress(&p->to, &net_from))
					continue;

				if (!c->replies || rtt < c->min_rtt)
					c->min_rtt = rtt;
				c->replies++;
				replied = true;
				if (c->replies == SAMPLES && now + GRACE_SECONDS < probe->deadline)
					probe->deadline = now + GRACE_SECONDS;
			}
			if (replied && c->replies < SAMPLES && !SendSample(p, c))
				probe->deadline = Sys_DoubleTime();
		}

		if (c->replies == SAMPLES)
			complete++;
		// Lowest RTT wins, as in ezQuake. A candidate cut short by a lost
		// ping or the deadline still competes with what it measured.
		if (c->replies && (!best || c->min_rtt < best->min_rtt))
			best = c;
	}
	if (complete == probe->count || Sys_DoubleTime() >= probe->deadline)
		Finish(p, best);
}
