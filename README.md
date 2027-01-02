# QWFWD: a QuakeWorld server proxy


## Supported architectures

The following architectures are fully supported by **[QTV][qtv]** and are available as prebuilt binaries:
* Linux amd64 (Intel and AMD 64-bits processors)
* Linux i686 (Intel and AMD 32-bit processors)
* Linux aarch (ARM 64-bit processors)
* Linux armhf (ARM 32-bit processors)
* Windows x64 (Intel and AMD 64-bits processors)
* Windows x86 (Intel and AMD 32-bit processors)

## Prebuilt binaries
You can find the prebuilt binaries on [this download page][qwfwd-builds].

## Prerequisites

None at the moment.

## Hostname resolution

DNS names in `prx`, `masters`, and `masters_filter_servers` work as before. If a
name is only resolvable through Avahi, use its IP address or add an entry to
`/etc/hosts` on the machine running qwfwd.

## IPv6 game forwarding

By default, `net_ip6 "auto"` tries to listen on all IPv6 addresses on the same
game port when the IPv4 bind address is `0.0.0.0`. If IPv6 is unavailable,
qwfwd logs the reason and continues on IPv4. With a specific IPv4 bind address,
`auto` listens only on IPv4.

In auto mode, qwfwd checks local IPv6 routing when it learns its first
IPv6 destination. UDP `connect()` selects a route without sending packets.
The check tries the IPv6 masters and up to four distinct server addresses,
rotating through the list on retries. One usable route keeps queries active.
Healthy routes need no periodic checks. Routing errors on the IPv6 listener
trigger a new check at most once per minute.

If all sampled destinations lack a route or source address, qwfwd pauses
IPv6 master queries, heartbeats and server probes. The listener and game
forwarding stay active. Retries start after one minute and double up to
one hour. An inconclusive check preserves the current state and retries
after one minute. Use `heartbeat` to recheck immediately after fixing
the network. A change to the master list also resets the timer.

Use `set net_ip6 "::"` in `qwfwd.cfg` to explicitly listen on all IPv6
addresses, or set a specific IPv6 address to bind only that address. An explicit
IPv6 bind must succeed for qwfwd to start and bypasses the route check.
Set `net_ip6 ""` to accept incoming requests only over IPv4. A client
connected to qwfwd over IPv4 can still reach
an IPv6 game server if the machine running qwfwd has IPv6 connectivity to that
server. qwfwd uses a separate IPv6 UDP socket per client to exchange game
traffic with the server.
qwfwd replies from the address the client reached. The existing `net_ip` and
positional bind address configure IPv4.

Use `[2001:db8::1]:27500` in `prx` for an IPv6 literal with a port. For
hostnames, the resolver honors the hosts file and DNS search order. For each DNS
name it tries A first and queries AAAA only if it gets no IPv4 address.

`whitelistadd`, `whitelistremove`, `addip`, and `removeip` accept IPv6
literals. An IPv6 ban matches a single address. Existing IPv4 wildcard bans
keep their meaning.

## UDP send errors

The first failure for each address family and error code includes the
destination IP and port. At the end of a 60-second window, qwfwd reports
how many repeats it suppressed across destinations. It tracks up to 16
distinct combinations per window and counts any others together.

## Building binaries

### Build from source with CMake

Install the essential build tools and CMake 3.14 or newer. CMake downloads
and statically links the pinned c-ares release for asynchronous DNS.
For an offline build, set `-DFETCHCONTENT_SOURCE_DIR_CARES=/path/to/c-ares-1.34.9`
to the unpacked release sources.
```bash
mkdir build && cmake -B build . && cmake --build build
```
Build artifacts would be inside ``build/`` directory, for unix like systems it would be ``qwfwd``.

You can also use ``build_cmake.sh`` script, it mostly suitable for cross compilation
and probably useless for experienced CMake user.
Some examples:
```
./build_cmake.sh linux-amd64
```
should build QWFWD for ``linux-amd64`` platform, release version, check [cross-cmake](tools/cross-cmake) directory for all platforms

```
B=Debug ./build_cmake.sh linux-amd64
```
should build QWFWD for linux-amd64 platform with debug

```
V=1 B=Debug ./build_cmake.sh linux-amd64
```
should build QWFWD for linux-amd64 platform with debug, verbose (useful if you need validate compiler flags)

```
G="Unix Makefiles" ./build_cmake.sh linux-amd64
```

force CMake generator to be unix makefiles

```
./build_cmake.sh linux-amd64
```

build QWFWD for ``linux-amd64`` version, you can provide
any platform combinations.

## PathProbe: source port selection

Different UDP source ports can take different routes to the same server. On
our servers about half of the proxy-server paths split their ports between
routes up to 2 ms apart, and a port keeps its route. PathProbe pings the next
hop from several source ports before the connection is set up and keeps the
fastest one, like ezQuake's `cl_portpingprobe` does on the client side.

PathProbe is on by default for QuakeWorld. A client opts out with
`setinfo pathprobe 0`; `sv_pathprobe_enable 0` turns it off for everyone.
Quake III connections never use it. Defaults in `qwfwd.cfg`:

```
set sv_pathprobe_enable 1
set sv_pathprobe_count 256
set sv_pathprobe_delay 1000
set sv_pathprobe_host_pps 8192
set sv_pathprobe_global_pps 32768
```

- `sv_pathprobe_count` is the number of candidate ports, including the
  original one, clamped to 1–500. Measured gains grow up to about 256
  candidates and level off after that.
- Each candidate gets up to three sequential pings. The lowest RTT any
  candidate measured wins; with no valid reply the original socket stays.
- `sv_pathprobe_delay` is the measurement deadline in milliseconds (default
  1000, maximum 10000, nonpositive values use the default). Once one
  candidate has three replies, the others have at most 25 ms to finish.
- Pings are limited per destination IP across ports (`sv_pathprobe_host_pps`)
  and overall (`sv_pathprobe_global_pps`, at most 65536) in any rolling
  second, and to 4096 candidate sockets across connections. Players joining
  at once share these limits; later ones get fewer candidates, or the normal
  handshake when nothing is left. qwfwd raises its soft open-files limit to
  8192 (within the hard limit) at startup.

`pathprobe_add <IPv4:port or [IPv6]:port>` restricts PathProbe to the listed
servers; an empty list allows every server the forwarding rules allow.
`pathprobe_clear` empties the list and SIGHUP rebuilds it from the config.
A destination change discards the old measurements.

Only a one-byte `A2A_ACK` from the exact target counts. Queued duplicates are
drained before another request. A delayed duplicate can still resemble a
fresh reply because the protocol has no request ID.

The selected socket carries the connection. For example:

```
[qwfwd] Source port 48327: min proxy-server RTT 11.52 ms (3/3 replies, 256 ports)
```

This reports the proxy's local UDP port and the minimum measured RTT to the
next hop. NAT may translate the port. The client-to-proxy path and game
processing time are outside this measurement.

Run the loopback tests with `python3 tests/pathprobe.py build/qwfwd`.

## Versioning

For the versions available, see the [tags on this repository][qwfwd-tags].

## Authors

  deurk
  qqshka
  VVD

## Code of Conduct

We try to stick to our code of conduct when it comes to interaction around this project. See the [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) file for details.

## License

This project is licensed under the GPL-2.0 License - see the [LICENSE.md](LICENSE.md) file for details.

## Acknowledgments

* Thanks to the fine folks on [Quakeworld Discord][discord-qw] for their support and ideas.

[qwfwd]: https://github.com/QW-Group/qwfwd
[qwfwd-tags]: https://github.com/QW-Group/qwfwd/tags
[qwfwd-builds]: https://builds.quakeworld.nu/qwfwd
[discord-qw]: http://discord.quake.world/
