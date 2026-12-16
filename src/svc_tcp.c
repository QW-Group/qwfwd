/*
	svc_tcp.c - TCP command handling and shared replies
*/

#include "qwfwd.h"

#define PINGSTATUS_TCP_REFRESH_SECONDS 5.0
// The reuse window is longer than the write deadline, so two snapshots suffice.
#define PINGSTATUS_TCP_SNAPSHOTS 2

typedef struct
{
	svc_tcp_response_t response; // First member for SVC_TCP_ReleaseSnapshot.
	double created;
	unsigned int readers;
	byte data[QRY_PINGSTATUS_V2_MAX_SIZE];
} svc_tcp_snapshot_t;

static svc_tcp_snapshot_t snapshots[PINGSTATUS_TCP_SNAPSHOTS];
static svc_tcp_snapshot_t *latest_snapshot;

static void SVC_TCP_ReleaseSnapshot(svc_tcp_response_t *response)
{
	svc_tcp_snapshot_t *snapshot = (svc_tcp_snapshot_t *)response;

	snapshot->readers--;
}

static svc_tcp_snapshot_t *SVC_TCP_PingStatusSnapshot(double now)
{
	if (latest_snapshot && now - latest_snapshot->created < PINGSTATUS_TCP_REFRESH_SECONDS)
		return latest_snapshot;

	for (size_t i = 0; i < PINGSTATUS_TCP_SNAPSHOTS; i++)
	{
		svc_tcp_snapshot_t *snapshot = &snapshots[i];
		if (!snapshot->readers)
		{
			snapshot->response = (svc_tcp_response_t){
				.data = snapshot->data,
				.size = QRY_BuildPingStatusV2(snapshot->data, now),
				.release = SVC_TCP_ReleaseSnapshot,
			};
			snapshot->created = now;
			latest_snapshot = snapshot;
			return snapshot;
		}
	}

	// A reader can expire after select wakes. Reuse the latest snapshot
	// until the next pass closes that reader and frees a slot.
	return latest_snapshot;
}

static qbool SVC_TCP_OffersPingStatusV2(const char *cursor, const char *end)
{
	qbool supported = false;

	for (;;)
	{
		unsigned int version = 0;

		if (cursor == end || *cursor < '1' || *cursor > '9')
			return false;
		do
		{
			version = version * 10 + (*cursor++ - '0');
			if (version > 255) // The response header has one byte for the selected version.
				return false;
		} while (cursor < end && *cursor >= '0' && *cursor <= '9');
		supported |= version == QRY_PINGSTATUS_V2_VERSION;
		if (cursor == end)
			return supported;
		if (*cursor++ != ',')
			return false;
	}
}

svc_tcp_response_t *SVC_TCP_Request(const char *request, size_t length, double now)
{
	// qwfwd currently supports only v2. If v3 is added, clients can send
	// "pingstatus v=3,2". A v3-capable proxy should reply with v3, while
	// a v2-only proxy will reply with v2.
	static const char prefix[] = "pingstatus v=";
	const size_t prefix_length = sizeof(prefix) - 1;
	svc_tcp_response_t *response;
	svc_tcp_snapshot_t *snapshot;

	if (length <= prefix_length || memcmp(request, prefix, prefix_length) ||
		!SVC_TCP_OffersPingStatusV2(request + prefix_length, request + length))
		return NULL;

	// Keep disabled replies out of the snapshot pool so either setting takes effect immediately.
	response = QRY_DisabledPingStatusV2();
	if (response)
		return response;

	snapshot = SVC_TCP_PingStatusSnapshot(now);
	snapshot->readers++;
	return &snapshot->response;
}

void SVC_TCP_ReleaseResponse(svc_tcp_response_t *response)
{
	if (response && response->release)
		response->release(response);
}
