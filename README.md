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
