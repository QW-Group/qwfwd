/*
	net_tcp.c - nonblocking TCP connections
*/

#include "qwfwd.h"

#ifndef _WIN32
#include <limits.h>
#include <sys/resource.h>
#endif

#define NET_TCP_LISTENERS 2
#define NET_TCP_CONNECTIONS 64
#define NET_TCP_PER_IP 16
#define NET_TCP_REQUEST_SIZE 64 // Includes the terminating newline.
#define NET_TCP_REQUEST_SECONDS 2.0
#define NET_TCP_WRITE_SECONDS 3.0
#define NET_TCP_LISTEN_RETRY_SECONDS 10
#define NET_TCP_ACCEPTS_PER_LISTENER 4
#define NET_TCP_ACCEPTS_PER_SECOND 32
#define NET_TCP_ACCEPT_BURST NET_TCP_CONNECTIONS
#define NET_TCP_OPERATIONS_PER_FRAME 16
#define NET_TCP_SEND_CHUNK (16 * 1024)
#define NET_TCP_BYTES_PER_SECOND (1024 * 1024)
#define NET_TCP_BURST_BYTES (2 * NET_TCP_BYTES_PER_SECOND)

typedef struct
{
	qbool active;
	net_socket_t socket;
	size_t poll_index;
	net_addr_t source;
	double deadline;
	size_t received;
	size_t sent;
	char request[NET_TCP_REQUEST_SIZE];
	svc_tcp_response_t *response;
} net_tcp_client_t;

typedef struct
{
	net_socket_t socket;
	size_t poll_index;
	double listen_retry_at;
	double accept_retry_at;
} net_tcp_listener_t;

static net_tcp_listener_t listeners[NET_TCP_LISTENERS] = {{.socket = INVALID_SOCKET}, {.socket = INVALID_SOCKET}};
static net_tcp_client_t clients[NET_TCP_CONNECTIONS];
static unsigned int next_client;
static size_t next_listener;
static double accept_credit = NET_TCP_ACCEPT_BURST;
static double write_credit = NET_TCP_BURST_BYTES;
static double credit_updated;
#ifndef _WIN32
static int socket_limit;

// Leave room for new game peers and one replacement UDP socket.
static qbool NET_TCP_HasSocketReserve(void)
{
	int peers = FWD_peers_count();
	int pending_peers = maxclients->integer > peers ? maxclients->integer - peers : 0;
	int free_slots = 0;

	if (socket_limit == 0)
		return true;
	if (pending_peers >= socket_limit)
		return false;

	// Count free slots directly, including holes below already open descriptors.
	for (int fd = 0; fd < socket_limit; fd++)
		if (fcntl(fd, F_GETFD) == -1 && errno == EBADF && ++free_slots > pending_peers)
			return true;
	return false;
}
#endif

static net_socket_t NET_TCP_OpenListener(net_socket_t udp_socket)
{
	net_addr_t local = {0};
	socklen_t address_size = sizeof(local);
	net_socket_t tcp_socket;
	unsigned long nonblocking = 1;
	int enabled = 1;
	char address[NET_ADDRSTRLEN];

	if (getsockname(udp_socket, &local.sa, &address_size) == SOCKET_ERROR)
	{
		Sys_Printf("pingstatus TCP: getsockname failed for UDP socket (%i), retrying in %d s\n",
			qerrno, NET_TCP_LISTEN_RETRY_SECONDS);
		return INVALID_SOCKET;
	}

	tcp_socket = socket(local.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);
	if (tcp_socket == INVALID_SOCKET)
	{
		Sys_Printf("pingstatus TCP: cannot open listener at %s (%i), retrying in %d s\n",
			NET_AdrToString(&local, address, sizeof(address)), qerrno, NET_TCP_LISTEN_RETRY_SECONDS);
		return INVALID_SOCKET;
	}
#ifndef _WIN32
	if (!NET_TCP_HasSocketReserve())
	{
		Sys_Printf("pingstatus TCP: reserving descriptors for UDP peers, retrying in %d s\n",
			NET_TCP_LISTEN_RETRY_SECONDS);
		closesocket(tcp_socket);
		return INVALID_SOCKET;
	}
#endif

	if (local.sa.sa_family == AF_INET6 &&
	    setsockopt(tcp_socket, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&enabled, sizeof(enabled)) == SOCKET_ERROR)
		goto failed;

#ifndef _WIN32
	if (setsockopt(tcp_socket, SOL_SOCKET, SO_REUSEADDR, (const char *)&enabled, sizeof(enabled)) == SOCKET_ERROR)
		goto failed;
#endif

	if (ioctlsocket(tcp_socket, FIONBIO, &nonblocking) == SOCKET_ERROR ||
	    bind(tcp_socket, &local.sa, address_size) == SOCKET_ERROR ||
	    listen(tcp_socket, NET_TCP_CONNECTIONS) == SOCKET_ERROR)
		goto failed;

	Sys_Printf("pingstatus TCP: listening at %s\n", NET_AdrToString(&local, address, sizeof(address)));
	return tcp_socket;

failed:
	{
		int error = qerrno;
		Sys_Printf("pingstatus TCP: listener at %s unavailable (%i), retrying in %d s\n",
			NET_AdrToString(&local, address, sizeof(address)), error, NET_TCP_LISTEN_RETRY_SECONDS);
		closesocket(tcp_socket);
		return INVALID_SOCKET;
	}
}

static void NET_TCP_UpdateListeners(double now)
{
	const net_socket_t udp_sockets[] = {net_socket, net_socket6};

	for (size_t i = 0; i < NET_TCP_LISTENERS; i++)
	{
		net_tcp_listener_t *listener = &listeners[i];

		if (udp_sockets[i] == INVALID_SOCKET || listener->socket != INVALID_SOCKET ||
		    now < listener->listen_retry_at)
			continue;

		listener->socket = NET_TCP_OpenListener(udp_sockets[i]);
		if (listener->socket == INVALID_SOCKET)
			listener->listen_retry_at = now + NET_TCP_LISTEN_RETRY_SECONDS;
	}
}

void NET_TCP_Init(void)
{
#ifndef _WIN32
	struct rlimit limit;

	if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur != RLIM_INFINITY)
		socket_limit = (int)min(limit.rlim_cur, (rlim_t)INT_MAX);
#endif

	NET_TCP_UpdateListeners(Sys_DoubleTime());
}

static void NET_TCP_Close(net_tcp_client_t *client)
{
	SVC_TCP_ReleaseResponse(client->response);
	closesocket(client->socket);
	memset(client, 0, sizeof(*client));
}

void NET_TCP_Shutdown(void)
{
	for (size_t i = 0; i < NET_TCP_CONNECTIONS; i++)
		if (clients[i].active)
			NET_TCP_Close(&clients[i]);

	for (size_t i = 0; i < NET_TCP_LISTENERS; i++)
		if (listeners[i].socket != INVALID_SOCKET)
			closesocket(listeners[i].socket);
}

int NET_TCP_Poll(net_poll_t *poll, int timeout_us)
{
	double now = Sys_DoubleTime();
	double elapsed = now - credit_updated;

	accept_credit = min(NET_TCP_ACCEPT_BURST,
		accept_credit + elapsed * NET_TCP_ACCEPTS_PER_SECOND);
	write_credit = min(NET_TCP_BURST_BYTES,
		write_credit + elapsed * NET_TCP_BYTES_PER_SECOND);
	credit_updated = now;

	for (size_t i = 0; i < NET_TCP_CONNECTIONS; i++)
	{
		net_tcp_client_t *client = &clients[i];
		double remaining_us;

		if (!client->active)
			continue;

		remaining_us = (client->deadline - now) * 1000000.0;
		if (remaining_us <= 0)
		{
			NET_TCP_Close(client);
			continue;
		}
		if (remaining_us < timeout_us)
			timeout_us = (int)remaining_us + 1;

		client->poll_index = NET_POLL_NONE;
		if (!client->response)
			client->poll_index = NET_PollAdd(poll, client->socket, NET_POLL_READ);
		else if (write_credit >= 1)
			client->poll_index = NET_PollAdd(poll, client->socket, NET_POLL_WRITE);
		else if (timeout_us > 1000)
			timeout_us = 1000; // Refill credit before selecting a writable socket again.
	}

	NET_TCP_UpdateListeners(now);

	for (size_t i = 0; i < NET_TCP_LISTENERS; i++)
	{
		net_tcp_listener_t *listener = &listeners[i];

		listener->poll_index = NET_POLL_NONE;
		if (listener->socket == INVALID_SOCKET || now < listener->accept_retry_at)
			continue;

		if (accept_credit >= 1)
			listener->poll_index = NET_PollAdd(poll, listener->socket, NET_POLL_READ);
		else
		{
			// A pending connection keeps the listener readable. Wait for credit.
			double refill_us = (1 - accept_credit) * 1000000.0 / NET_TCP_ACCEPTS_PER_SECOND;
			timeout_us = min(timeout_us, (int)refill_us + 1);
		}
	}

	return timeout_us;
}

static void NET_TCP_Accept(net_tcp_listener_t *listener)
{
	for (int accepted = 0; accepted < NET_TCP_ACCEPTS_PER_LISTENER && accept_credit >= 1; accepted++)
	{
		net_addr_t source = {0};
		socklen_t source_size = sizeof(source);
		net_socket_t socket = accept(listener->socket, &source.sa, &source_size);
		net_tcp_client_t *slot = NULL;
		unsigned int same_ip = 0;
		unsigned long nonblocking = 1;
		double now;

		if (socket == INVALID_SOCKET)
		{
			// A full descriptor table can leave the listener continuously readable.
			if (qerrno != EWOULDBLOCK)
				listener->accept_retry_at = Sys_DoubleTime() + 0.1;
			return;
		}

		// Count every accepted socket, including connections refused below.
		accept_credit--;
		now = Sys_DoubleTime();

		// Scope and port are irrelevant to the per-IP connection limit.
		if (source.sa.sa_family == AF_INET6)
			source.v6.sin6_scope_id = 0;

		for (size_t i = 0; i < NET_TCP_CONNECTIONS; i++)
		{
			net_tcp_client_t *client = &clients[i];
			if (!client->active)
			{
				if (!slot)
					slot = client;
			}
			else if (NET_CompareBaseAddress(&source, &client->source))
				same_ip++;
		}

		if (!slot || same_ip >= NET_TCP_PER_IP || SV_IsBanned(&source) ||
#ifndef _WIN32
		    !NET_TCP_HasSocketReserve() ||
#endif
		    ioctlsocket(socket, FIONBIO, &nonblocking) == SOCKET_ERROR)
		{
			closesocket(socket);
			continue;
		}

		slot->socket = socket;
		slot->source = source;
		slot->deadline = now + NET_TCP_REQUEST_SECONDS;
		slot->active = true;
	}
}

static void NET_TCP_Read(net_tcp_client_t *client, double now)
{
	char *chunk = client->request + client->received;
	int received = recv(client->socket, chunk,
		(int)(sizeof(client->request) - client->received), 0);

	if (received > 0)
	{
		const char *newline = memchr(chunk, '\n', (size_t)received);

		client->received += received;
		if (!newline && client->received < sizeof(client->request))
			return;

		if (newline == chunk + received - 1)
			client->response = SVC_TCP_Request(client->request, client->received - 1, now);
		if (client->response)
		{
			client->deadline = now + NET_TCP_WRITE_SECONDS;
			return;
		}
	}
	else if (received == SOCKET_ERROR && qerrno == EWOULDBLOCK)
		return;

	NET_TCP_Close(client);
}

static void NET_TCP_Write(net_tcp_client_t *client)
{
	const svc_tcp_response_t *response = client->response;
	size_t length = min(response->size - client->sent, NET_TCP_SEND_CHUNK);
	int sent;

	length = min(length, (size_t)write_credit);
	if (!length)
		return;

	sent = send(client->socket, (const char *)response->data + client->sent, (int)length, 0);
	if (sent > 0)
	{
		write_credit -= sent;
		client->sent += sent;
		if (client->sent < response->size)
			return;
	}
	else if (sent == SOCKET_ERROR && qerrno == EWOULDBLOCK)
		return;

	NET_TCP_Close(client);
}

void NET_TCP_Service(const net_poll_t *poll)
{
	unsigned int index = next_client;
	int operations = 0;

	for (size_t visited = 0; visited < NET_TCP_CONNECTIONS &&
	     operations < NET_TCP_OPERATIONS_PER_FRAME; visited++, index = (index + 1) % NET_TCP_CONNECTIONS)
	{
		net_tcp_client_t *client = &clients[index];
		double now;
		short events;

		if (!client->active)
			continue;

		now = Sys_DoubleTime();
		events = NET_PollEvents(poll, client->poll_index);
		if (now >= client->deadline || (events & (POLLERR | POLLNVAL)))
			NET_TCP_Close(client);
		else if (client->response && write_credit >= 1 && (events & NET_POLL_WRITE))
		{
			NET_TCP_Write(client);
			next_client = (index + 1) % NET_TCP_CONNECTIONS;
			operations++;
		}
		else if (!client->response && (events & (NET_POLL_READ | POLLHUP)))
		{
			NET_TCP_Read(client, now);
			next_client = (index + 1) % NET_TCP_CONNECTIONS;
			operations++;
		}
		else if (events & POLLHUP)
			NET_TCP_Close(client);
	}

	// Alternate which listener gets the next token when both have a backlog.
	for (size_t visited = 0, i = next_listener; visited < NET_TCP_LISTENERS && accept_credit >= 1;
	     visited++, i = (i + 1) % NET_TCP_LISTENERS)
	{
		net_tcp_listener_t *listener = &listeners[i];
		short events = NET_PollEvents(poll, listener->poll_index);

		if (events & POLLNVAL)
		{
			listener->socket = INVALID_SOCKET;
			listener->listen_retry_at = Sys_DoubleTime() + NET_TCP_LISTEN_RETRY_SECONDS;
		}
		else if (events & (NET_POLL_READ | POLLERR | POLLHUP))
		{
			NET_TCP_Accept(listener);
			next_listener = (i + 1) % NET_TCP_LISTENERS;
		}
	}
}
