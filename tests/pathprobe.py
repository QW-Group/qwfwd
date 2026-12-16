#!/usr/bin/env python3
"""Black-box UDP tests; no public server or third-party Python package needed."""
import collections
from contextlib import ExitStack, contextmanager
import heapq
import os
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

OOB = b"\xff" * 4
REPORT = re.compile(rb"Source port (\d+): min proxy-server RTT ([\d.]+) ms \((\d+)/3 replies, (\d+) ports\)")


def udp(host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((host, 0))
    except OSError:
        sock.close()
        raise
    return sock


def target(server):
    host, port = server.getsockname()[:2]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@contextmanager
def running(binary, client, allowed, count=1, deadline=250, enable=True, cvars=(), config=""):
    with udp() as reservation:
        proxy = reservation.getsockname()
    args = [binary, str(proxy[1]), proxy[0], "+developer", "1",
            "+masters_query", "0", "+masters_heartbeat", "0",
            "+sv_pathprobe_count", str(count), "+sv_pathprobe_delay", str(deadline)]
    args += ["+sv_pathprobe_enable", "1" if enable else "0"]
    for name, value in cvars:
        args += ["+" + name, str(value)]
    for server in allowed:
        args += ["+pathprobe_add", target(server)]
    with tempfile.TemporaryDirectory(prefix="qwfwd-test-") as directory, tempfile.TemporaryFile() as log:
        if config:
            with open(os.path.join(directory, "qwfwd.cfg"), "w") as cfg:
                cfg.write(config)
        proc = subprocess.Popen(args, cwd=directory, stdout=log, stderr=log)
        try:
            client.settimeout(0.05)
            stop = time.monotonic() + 5
            while True:
                assert proc.poll() is None, "proxy exited during startup"
                client.sendto(OOB + b"getchallenge\n", proxy)
                try:
                    match = re.match(rb"\xff{4}c(-?\d+)", client.recv(8192))
                    if match:
                        break
                except (socket.timeout, ConnectionResetError):
                    pass
                assert time.monotonic() < stop, "no challenge"
            client.settimeout(2)

            def join(server, opt="1"):
                info = f"\\name\\pathprobe-test\\prx\\{target(server)}"
                if opt is not None:
                    info += "\\pathprobe\\" + opt
                client.sendto(OOB + b"connect 28 12345 " + match[1] + b' "' + info.encode() + b'"\n', proxy)

            join.process = proc
            yield join, proxy
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log.seek(0)
            output = log.read().decode(errors="replace")
            if sys.exc_info()[0] is not None:
                print(output, file=sys.stderr)
            assert "ERROR: AddressSanitizer" not in output, output
            assert "runtime error:" not in output, output


def scenario(binary, name, count, delays, expected_index=None, expected_samples=3,
             deadline=1000, reconnect=False, noise=False, require_all=True, max_wait=None,
             expected_ports=None, cvars=()):
    expected_ports = expected_ports or count
    with udp() as server, udp() as stranger, udp() as client, \
            running(binary, client, [server], count, deadline, cvars=cvars) as (join, proxy):
        old_winner = None
        for cycle in range(2 if reconnect else 1):
            ports = []
            requests = collections.Counter()
            scheduled = []
            report = None
            connected_port = None
            acknowledged = False
            started = time.monotonic()
            join(server)
            if old_winner is not None:
                # Late game traffic reaches the reused socket AFTER its
                # initial drain, before any legitimate probe reply.
                for offset in (0.003, 0.006, 0.009):
                    heapq.heappush(scheduled, (started + offset, b"game-packet", old_winner))
            stop = started + 5
            while time.monotonic() < stop:
                now = time.monotonic()
                while scheduled and scheduled[0][0] <= now:
                    _, payload, address = heapq.heappop(scheduled)
                    server.sendto(payload, address)
                wait = max(0, min(0.05, scheduled[0][0] - now)) if scheduled else 0.05
                ready, _, _ = select.select([server, client], [], [], wait)
                for sock in ready:
                    data, address = sock.recvfrom(8192)
                    if sock is client:
                        if REPORT.search(data):
                            report = REPORT.search(data)
                        if data.startswith(OOB + b"j"):
                            acknowledged = True
                            elapsed = time.monotonic() - started
                        continue
                    if data.startswith(OOB + b"ping"):
                        if address not in ports:
                            ports.append(address)
                        index = ports.index(address)
                        sample = requests[address]
                        requests[address] += 1
                        if noise:
                            # Includes the right byte with wrong length,
                            # connectionless header, and wrong sender.
                            for payload in (b"x", b"l-extra", OOB + b"l", b"game-packet"):
                                server.sendto(payload, address)
                            stranger.sendto(b"l", address)
                        delay = delays(index, sample)
                        if delay is not None:
                            heapq.heappush(scheduled, (time.monotonic() + delay, b"l", address))
                    elif data.startswith(OOB + b"getchallenge"):
                        server.sendto(OOB + b"c123\x00", address)
                    elif data.startswith(OOB + b"connect"):
                        connected_port = address
                        server.sendto(OOB + b"j", address)
                if connected_port is not None and acknowledged:
                    break
            assert connected_port is not None and acknowledged, "connection did not complete"
            assert len(ports) == expected_ports, (len(ports), expected_ports)
            if expected_index is None:
                assert report is None, "invalid packets produced a fabricated RTT"
                assert all(n == 1 for n in requests.values()), "invalid replies advanced sampling"
                assert connected_port == ports[0], "no-reply fallback changed socket"
            else:
                assert connected_port == ports[expected_index], (connected_port, ports)
                assert report is not None, "missing RTT report"
                assert int(report[1]) == connected_port[1], "reported source port differs from connection"
                assert int(report[3]) == expected_samples, report.group()
                assert int(report[4]) == expected_ports, report.group()
                expected_min = min(delays(expected_index, sample) for sample in range(expected_samples)) * 1000
                measured = float(report[2])
                assert expected_min - 1 <= measured < expected_min + 20, (measured, expected_min)
            if require_all and expected_samples == 3 and expected_index is not None:
                assert all(n == 3 for n in requests.values()), requests
            if max_wait is not None:
                assert elapsed < max_wait, elapsed
            old_winner = connected_port
        print(f"PASS {name}")


def packet(server, prefix):
    server.settimeout(2)
    data, address = server.recvfrom(8192)
    assert data.startswith(OOB + prefix), (prefix, data)
    return address


def fallback_tests(binary):
    with udp() as server, udp() as other, udp() as client:
        for name, enabled, targets, opt in [
            ("disabled", False, [server], "1"),
            ("port mismatch", True, [other], "1"),
            ("opt-out", True, [server], "0"),
        ]:
            with running(binary, client, targets, enable=enabled) as (join, _):
                join(server, opt)
                packet(server, b"getchallenge")
                packet(client, b"j")
                print("PASS", name, "uses normal handshake")


def default_on_tests(binary):
    with udp() as server, udp() as client:
        for name, targets, opt in [
            ("no setinfo", [server], None),
            ("other setinfo value", [server], "1x"),
            ("empty list", [], None),
        ]:
            with running(binary, client, targets) as (join, _):
                join(server, opt)
                for _ in range(3):
                    addr = packet(server, b"ping")
                    server.sendto(b"l", addr)
                assert REPORT.search(client.recv(8192))
                packet(client, b"j")
                assert packet(server, b"getchallenge") == addr
                print("PASS", name, "probes by default")


def switch_tests(binary):
    with udp() as a, udp() as b, udp() as client, running(binary, client, [a, b]) as (join, proxy):
        join(a)
        old = packet(a, b"ping")
        a.sendto(b"l", old)
        packet(a, b"ping")
        join(b)
        for _ in range(3):
            new = packet(b, b"ping")
            time.sleep(.009)
            b.sendto(b"l", new)
        report = REPORT.search(client.recv(8192))
        assert report and float(report[2]) >= 8 and int(report[3]) == 3, report
        packet(client, b"j")
        assert packet(b, b"getchallenge") == new
        b.sendto(OOB + b"c123\x00", new)
        assert packet(b, b"connect") == new
        b.sendto(OOB + b"j", new)
        b.sendto(b"server-data", new)
        assert client.recv(8192) == b"server-data"
        client.sendto(b"client-data", proxy)
        assert b.recvfrom(8192) == (b"client-data", new)
        print("PASS server switch discards old samples and relays game traffic")

    with udp() as server, udp() as client, running(binary, client, [server]) as (join, proxy):
        join(server)
        packet(server, b"ping")
        join(server)
        with socket.create_connection(proxy, timeout=2) as tcp:
            tcp.sendall(b"pingstatus v=2\n")
            assert tcp.makefile("rb").read(11) == b"QWPS\x02" + bytes(6)
        join(server, "0")
        packet(server, b"getchallenge")
        packet(client, b"j")
        print("PASS duplicate connect, concurrent TCP pingstatus and opt-out")


def deadline_test(binary):
    with udp() as server, udp() as client, running(binary, client, [server], deadline=20) as (join, _):
        join(server)
        address = packet(server, b"ping")
        start = time.monotonic()
        time.sleep(.04)
        server.sendto(b"l", address)
        packet(client, b"j")
        assert packet(server, b"getchallenge") == address
        assert time.monotonic() - start < .09
        print("PASS no RTT or extra sample after deadline")


OLD_BUDGET = (("sv_pathprobe_host_pps", 24), ("sv_pathprobe_global_pps", 96))


def budget_test(binary):
    with udp() as a, udp() as b, udp() as client, \
            running(binary, client, [a, b], count=8, cvars=OLD_BUDGET) as (join, _):
        join(a)
        for _ in range(24):
            addr = packet(a, b"ping")
            a.sendto(b"l", addr)
        assert REPORT.search(client.recv(8192))
        packet(client, b"j")
        packet(a, b"getchallenge")
        join(b)
        packet(b, b"getchallenge")
        packet(client, b"j")
        print("PASS per-host budget shared across ports, normal handshake still works")


def reload_test(binary):
    if not hasattr(signal, "SIGHUP"):
        print("SKIP SIGHUP unavailable")
        return
    # Only the command line allows this server; the reloaded config lists another.
    with udp() as server, udp() as other, udp() as client, \
            running(binary, client, [server], deadline=1000,
                    config=f"pathprobe_add {target(other)}\n") as (join, _):
        join(server)
        packet(server, b"ping")
        join.process.send_signal(signal.SIGHUP)
        packet(server, b"getchallenge")
        packet(client, b"j")
        join(server)
        packet(server, b"getchallenge")
        packet(client, b"j")
        print("PASS reload clears stale permissions and stops active sampling")


def ipv6_test(binary):
    try:
        server = udp("::1")
    except OSError:
        print("SKIP IPv6 loopback unavailable")
        return
    with server, udp() as client, udp() as v4, running(binary, client, [v4, server]) as (join, _):
        join(v4)
        packet(v4, b"ping")
        join(server)
        for _ in range(3):
            addr = packet(server, b"ping")
            server.sendto(b"l", addr)
        assert REPORT.search(client.recv(8192))
        packet(client, b"j")
        assert packet(server, b"getchallenge") == addr
        print("PASS IPv4 to IPv6 switch and bracketed IPv6 endpoint")


def global_budget_test(binary):
    # Some systems expose just one IPv4 loopback address.
    with ExitStack() as stack:
        try:
            servers = [stack.enter_context(udp(f"127.0.0.{i}")) for i in range(1, 6)]
        except OSError:
            print("SKIP multiple loopback addresses unavailable")
            return
        client = stack.enter_context(udp())
        join, _ = stack.enter_context(running(binary, client, servers, count=8, cvars=OLD_BUDGET))
        for server in servers[:-1]:
            join(server)
            for _ in range(24):
                addr = packet(server, b"ping")
                server.sendto(b"l", addr)
            assert REPORT.search(client.recv(8192))
            packet(client, b"j")
            packet(server, b"getchallenge")
        join(servers[-1])
        packet(servers[-1], b"getchallenge")
        packet(client, b"j")
        time.sleep(1.05)
        join(servers[-1])
        packet(servers[-1], b"ping")
        print("PASS global budget and recovery after one second")


def main():
    binary = os.path.abspath(sys.argv[1])
    scenario(binary, "third sample changes winner", 2,
             lambda i, n: 0.042 if i == 0 else (0.006 if n == 2 else 0.051), 1)
    scenario(binary, "reject invalid replies and preserve socket on reconnect", 2,
             lambda i, n: 0.025 if i == 0 else 0.050, 0, noise=True, reconnect=True, require_all=False)
    scenario(binary, "only invalid replies: no RTT and original socket", 2,
             lambda i, n: None, deadline=20, noise=True, max_wait=.09)
    scenario(binary, "deadline reports partial sampling", 1,
             lambda i, n: 0.020 if n == 0 else None, 0, expected_samples=1, deadline=150)
    scenario(binary, "last of eight candidates wins", 8,
             lambda i, n: 0.005 if i == 7 else 0.030, 7, require_all=False)
    scenario(binary, "lowest RTT wins even with fewer replies, without waiting a second", 2,
             lambda i, n: .012 if i else (.006 if n == 0 else None), 0, expected_samples=1,
             require_all=False, max_wait=.25)
    scenario(binary, "short budget gives fewer candidates instead of none", 8,
             lambda i, n: 0.005 if i == 3 else 0.030, 3, expected_ports=4,
             require_all=False, cvars=(("sv_pathprobe_host_pps", 12),))
    scenario(binary, "500 candidates and the last one wins", 500,
             lambda i, n: 0.010 if i == 499 else 0.080, 499, require_all=False)
    scenario(binary, "more than 500 candidates is clamped to 500", 600,
             lambda i, n: 0.010 if i == 0 else 0.080, 0, expected_ports=500, require_all=False)
    fallback_tests(binary)
    default_on_tests(binary)
    switch_tests(binary)
    deadline_test(binary)
    budget_test(binary)
    reload_test(binary)
    ipv6_test(binary)
    global_budget_test(binary)


if __name__ == "__main__":
    main()
