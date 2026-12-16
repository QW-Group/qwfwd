/*
 * Optional QuakeWorld source port selection.
 * The peer owns its original socket until selection succeeds.
 */
#include "qwfwd.h"

#define MAX_TARGETS 1024
#define MAX_CANDIDATES 8
#define MAX_ACTIVE 32
#define SAMPLES 3
#define PER_HOST_PPS 24
#define GLOBAL_PPS 96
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

static cvar_t *enabled, *port_count, *delay_ms;
static net_addr_t targets[MAX_TARGETS];
static int target_count, active;

// Keep actual send times across reconnects and config reloads. Count all ports
// on a host together. The global limit bounds both storage and lookup cost.
static struct
{
	net_addr_t to;
	double time;
} history[GLOBAL_PPS];
static int next_send, history_count;

static qbool Allowed(const net_addr_t *to)
{
	int i;

	if (enabled->integer != 1)
		return false;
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
	enabled = Cvar_Get("sv_pathprobe_enable", "0", 0);
	port_count = Cvar_Get("sv_pathprobe_count", "4", 0);
	delay_ms = Cvar_Get("sv_pathprobe_delay", "250", 0);
	Cmd_AddCommand("pathprobe_add", AddTarget);
	Cmd_AddCommand("pathprobe_clear", PathProbe_Clear);
	PathProbe_Clear();
}

static int Budget(const net_addr_t *to, double now)
{
	int i, global = GLOBAL_PPS, host = PER_HOST_PPS;

	for (i = 0; i < history_count; i++)
	{
		if (now - history[i].time >= 1.0)
			continue;
		global--;
		if (NET_CompareBaseAddress(to, &history[i].to))
			host--;
	}
	return host < global ? host : global;
}

static qbool SendSample(peer_t *p, candidate_t *c)
{
	static const char ping[] = "\xff\xff\xff\xff" "ping\n";
	double now = Sys_DoubleTime();

	if (now >= p->probe->deadline || Budget(&p->to, now) == 0)
		return false;

	history[next_send].time = now;
	history[next_send].to = p->to;
	next_send = (next_send + 1) % GLOBAL_PPS;
	if (history_count < GLOBAL_PPS)
		history_count++;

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

	Info_ValueForKey(p->userinfo, "pathprobe", value, sizeof(value));
	if (strcmp(value, "1") || !Allowed(&p->to))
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
		delay = 250;
	if (delay > 1000)
		delay = 1000;

	now = Sys_DoubleTime();
	if (active + count > MAX_ACTIVE || Budget(&p->to, now) < count * SAMPLES)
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
		if (c->replies && (!best || c->replies > best->replies ||
		    (c->replies == best->replies && c->min_rtt < best->min_rtt)))
			best = c;
	}
	if (complete == probe->count || Sys_DoubleTime() >= probe->deadline)
		Finish(p, best);
}
