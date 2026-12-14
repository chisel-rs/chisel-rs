#!/usr/bin/env python3
"""Compare chisel with popular VPNs on one emulated link (bead crs-10g.11).

A client and a server network namespace are joined by a veth pair with tc netem on both ends
(latency, loss, a rate), and each contender, a tunnel from the client to a peer behind the
server, is started, measured and stopped on it. Every contender is measured by the same code:

- connect time: from starting the tunnel's client side to the first answer through it;
- latency: a 1-byte ping-pong over one connection (median, p95, jitter);
- throughput, both ways: a fixed time of bulk data over one connection, in Mbit/s;
- CPU: the whole host's busy time while the throughput ran (kernel WireGuard has no process to
  ask), and the resident memory of the tunnel's processes (none for a kernel tunnel).

chisel-rs is measured in each of its carriers (a forwarded port, a SOCKS remote, the userspace
VPN, a real TUN device, and the QUIC data path), and each of those with the hybrid post-quantum
key exchange it negotiates by default, with `--require-pq`, and as a classical build
(`classical-source`). For chisel it also reports the median time from a fresh client start to
the first answer, over several starts, apart from the steady-state throughput.

A contender reaches the peer in one of two ways, `direct` (a local forwarded port, or a routed
tunnel address) or through a SOCKS5 proxy. It needs root: the Bench-VPN workflow uses sudo, and
without root the script re-runs itself in a user and network namespace of its own, where the
chisel contenders work and the kernel ones (WireGuard, OpenVPN, sshd) may not.

    scripts/vpn_bench.py run --chisel-rs <target dir>/release/chisel --chisel-go /path/chisel-go \
        --json vpn.json --md vpn.md
    scripts/vpn_bench.py doc --json vpn.json --doc docs/bench/vpn-compare.md

`run --flame DIR` also profiles the chisel processes (scripts/vpn_flame.py); perf slows them, so
its numbers are not for recording.
"""

import argparse
import fcntl
import json
import os
import re
import select
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

import vpn_flame
import vpn_perf
import vpn_tailscale as ts
from generated_block import splice_text

START = "<!-- VPNBENCH:START -->"
END = "<!-- VPNBENCH:END -->"

NS_CLIENT, NS_SERVER = "vb-client", "vb-server"
SERVER_IP, CLIENT_IP = "10.99.0.1", "10.99.0.2"
PEER_PORT = 7000
# A reverse remote's listeners on the server side (crs-y8to).
REVERSE_PORT, REVERSE_SOCKS_PORT = 7002, 1082
# The UDP rows: iperf3's port, its datagram size (fits every tunnel's MTU), and the load offered
# per profile, in Mbit/s: the link's rate where it has one, and a high fixed rate on lan.
IPERF_PORT, IPERF_LEN = 5201, 1200
UDP_OFFERED_MBIT = {"lan": 2000, "wan": 100, "lossy": 100}
# The TUN mode: the peer's second address, which only the VPN reaches (routing the server's
# own address into the device would loop the carrier into itself), the client's fixed address,
# the device and the descriptor the client gets it on.
VPN_PEER_IP, TUN_ADDR, TUN_DEV, TUN_FD = "10.98.0.1", "100.64.0.2", "vbtun", 3
# The L3 mode carries IPv6 only: the peer's and the client's addresses, and the pool.
VPN_PEER6, TUN_ADDR6, TUN_POOL6 = "fd98::1", "fd64::2", "fd64::/64"
HANDSHAKES = 7
QUIC_UP, QUIC_DOWN = "QUIC data path: connected", "QUIC unavailable"
CHUNK = b"x" * 65536
# This script, which runs itself again inside a namespace.
HERE = str(Path(__file__).resolve())


# ---- the emulated link -------------------------------------------------------------------


@dataclass(frozen=True)
class Netem:
    """What tc netem does to each direction of the link."""

    delay_ms: float = 0
    loss_pct: float = 0
    rate_mbit: float = 0

    def args(self):
        out = []
        if self.delay_ms:
            out += ["delay", f"{self.delay_ms:g}ms"]
        if self.loss_pct:
            out += ["loss", f"{self.loss_pct:g}%"]
        if self.rate_mbit:
            out += ["rate", f"{self.rate_mbit:g}mbit"]
        return out

    def probe_timeout(self):
        """How long one connect attempt waits before the next: two round trips and a little."""
        return 0.02 + 4 * self.delay_ms / 1000


# Delays are per direction, so the round trip is twice the delay.
PROFILES = {
    "lan": Netem(),
    "wan": Netem(delay_ms=20, rate_mbit=100),
    "lossy": Netem(delay_ms=20, loss_pct=1, rate_mbit=100),
}


# ---- measuring ---------------------------------------------------------------------------


class NoTunnel(Exception):
    """Nothing answered through the tunnel within the wait."""


def percentile(sorted_values, p):
    """The nearest-rank p-th percentile of an ascending list."""
    rank = max(1, -(-len(sorted_values) * p // 100))
    return sorted_values[int(rank) - 1]


def summarize_latency(samples):
    if not samples:
        return {"median": None, "p95": None, "jitter": None}
    ordered = sorted(samples)
    # Jitter as RFC 3550 means it: the mean change from one sample to the next, in arrival order.
    steps = [abs(b - a) for a, b in zip(samples, samples[1:])]
    return {
        "median": statistics.median(ordered),
        "p95": percentile(ordered, 95),
        "jitter": statistics.mean(steps) if steps else 0.0,
    }


def wait_port(host, port, timeout):
    deadline = time.time() + timeout
    while True:
        try:
            socket.create_connection((host, port), timeout=1).close()
            return True
        except OSError:
            if time.time() > deadline:
                return False
            time.sleep(0.1)


def read_line(conn):
    line = b""
    while not line.endswith(b"\n"):
        byte = conn.recv(1)
        if not byte:
            break
        line += byte
    return line.decode().strip()


def serve_peer(port, stop, host="0.0.0.0"):
    """The peer behind the tunnel: PING echoes each byte, UP counts what it is sent and says how
    much and how long, DOWN <seconds> sends bulk data for that long."""
    every = host == "0.0.0.0"
    listener = socket.create_server(
        ("::" if every else host, port),
        family=socket.AF_INET6 if every else socket.AF_INET,
        dualstack_ipv6=every,
        backlog=16,
    )

    def handle(conn):
        with conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            mode = read_line(conn).split()
            if not mode:
                return
            try:
                if mode[0] == "PING":
                    while data := conn.recv(1):
                        conn.sendall(data)
                elif mode[0] == "UP":
                    total, first = 0, None
                    while data := conn.recv(262144):
                        first = first or time.time()
                        total += len(data)
                    elapsed = time.time() - first if first else 0
                    conn.sendall(f"{total} {elapsed}\n".encode())
                elif mode[0] == "DOWN":
                    end = time.time() + float(mode[1])
                    while time.time() < end:
                        conn.sendall(CHUNK)
            except OSError:
                pass

    listener.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    listener.close()


def socks5_connect(proxy, host, port, timeout=10):
    """A connection to host:port through the SOCKS5 proxy at proxy (host, port); an IPv4 literal
    goes as an address, anything else as a name for the proxy to resolve."""
    conn = socket.create_connection(proxy, timeout=timeout)
    try:
        conn.sendall(b"\x05\x01\x00")
        if conn.recv(2) != b"\x05\x00":
            raise OSError("socks5: no acceptable method")
        try:
            addr = b"\x01" + socket.inet_aton(host)
        except OSError:
            addr = b"\x03" + bytes([len(host)]) + host.encode()
        conn.sendall(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
        head = conn.recv(4)
        if len(head) < 4 or head[1] != 0:
            raise OSError(f"socks5: connect refused ({head!r})")
        rest = {1: 4, 4: 16}.get(head[3])
        if rest is None:
            rest = conn.recv(1)[0]
        got = 0
        while got < rest + 2:
            chunk = conn.recv(rest + 2 - got)
            if not chunk:
                raise OSError("socks5: short reply")
            got += len(chunk)
        return conn
    except BaseException:
        conn.close()
        raise


def ping_open(via, target, connect_timeout):
    """A connection through `via` that has already answered one PING byte; OSError if not yet.

    A direct connect is retried quickly (a TUN route's first SYN is lost before the client holds
    the device, and the kernel's retry is a second away), but the answer is waited for."""
    kind, proxy = via
    if kind == "socks":
        conn = socks5_connect(proxy, *target)
    else:
        conn = socket.create_connection(target, timeout=connect_timeout)
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(10)
        conn.sendall(b"PING\nx")
        if conn.recv(1) != b"x":
            raise OSError("no answer")
        return conn
    except BaseException:
        conn.close()
        raise


def stop_group(proc):
    """Stop a process group, firmly if it does not go."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def handshake_ms(via, target, argv, repeat=HANDSHAKES, wait=30, wait_line="", probe=0.3):
    """Start the client `argv` `repeat` times and time each start to the first answer through
    the tunnel (and, with wait_line, to that line in its output): {"samples", "median"} in ms."""
    samples = []
    for _ in range(repeat):
        with tempfile.TemporaryFile() as log:
            start = time.perf_counter()
            proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                answered = False
                while True:
                    if not answered:
                        try:
                            ping_open(via, target, probe).close()
                            answered = True
                        except OSError:
                            pass
                    if answered and wait_line:
                        log.seek(0)
                        if wait_line in log.read().decode(errors="replace"):
                            break
                    elif answered:
                        break
                    if time.perf_counter() - start > wait:
                        raise NoTunnel(f"no answer through a fresh client within {wait:g}s")
                    time.sleep(0.005)
                samples.append((time.perf_counter() - start) * 1000)
            finally:
                stop_group(proc)
    return {"samples": samples, "median": statistics.median(samples)}


def measure(via, target, duration, pings, wait, probe=0.3):
    """Measure the tunnel `via` ("direct", None) or ("socks", (host, port)) to the peer at
    target (host, port): when it first answers, ping-pong latency, and bulk throughput."""
    kind, proxy = via
    host, port = target

    def open_conn():
        conn = (
            socks5_connect(proxy, host, port)
            if kind == "socks"
            else socket.create_connection((host, port), timeout=5)
        )
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(duration + 20)
        return conn

    deadline = time.time() + wait
    while True:
        try:
            conn = ping_open(via, target, probe)
            ready_ts = time.time()
            break
        except OSError:
            pass
        if time.time() > deadline:
            raise NoTunnel(f"no answer through the tunnel within {wait:g}s")
        time.sleep(0.2)
    latencies = []
    for _ in range(pings):
        start = time.perf_counter()
        conn.sendall(b"x")
        conn.recv(1)
        latencies.append((time.perf_counter() - start) * 1000)
    conn.close()

    down = open_conn()
    down.sendall(f"DOWN {duration}\n".encode())
    total, first, last = 0, None, None
    try:
        while data := down.recv(262144):
            first = first or time.time()
            last = time.time()
            total += len(data)
    except OSError:
        pass
    down.close()
    down_mbit = total * 8 / (last - first) / 1e6 if first and last and last > first else 0.0

    up = open_conn()
    up.sendall(b"UP\n")
    end = time.time() + duration
    try:
        while time.time() < end:
            up.sendall(CHUNK)
        up.shutdown(socket.SHUT_WR)
        sent, elapsed = read_line(up).split()
        up_mbit = int(sent) * 8 / float(elapsed) / 1e6 if float(elapsed) > 0 else 0.0
    except (OSError, ValueError):
        up_mbit = 0.0
    up.close()
    return {
        "ready_ts": ready_ts,
        "latency_ms": latencies,
        "down_mbit": down_mbit,
        "up_mbit": up_mbit,
    }


# ---- the contenders' command lines -------------------------------------------------------


def chisel_commands(
    binary, kind, server_ip, domain, identities=None, identity=None, variant="", tls=None
):
    """(server argv, client argv) of a chisel contender.

    kind: "ws" (a forwarded port), "socks" (a SOCKS remote), "reverse-ws" and "reverse-socks"
    (the same reversed: the server listens, the client dials), "wss" (a forwarded port over TLS,
    `tls` being the server's (key, certificate)), "vpn-socks" (VPN userspace mode),
    "vpn-tun" (VPN over a TUN device), "vpn-l3" (its L3 mode, a TUN at each end), "quic-ws" or "quic-socks" (the QUIC data path).
    variant: "" (as it is), "ext" (--extended, no other change), "require-pq" or "classical"
    (--extended, run with the classical build)."""
    url = f"http://{server_ip}:8080"
    server = [binary, "server", "--port", "8080"]
    client = [binary, "client"]
    if kind == "wss":
        if not tls:
            raise ValueError("wss needs the server's key and certificate")
        key, cert = tls
        server += ["--tls-key", key, "--tls-cert", cert]
        client += ["--tls-ca", cert]
        return server, client + [f"https://{server_ip}:8080", f"127.0.0.1:7001:{server_ip}:{PEER_PORT}"]
    if kind == "reverse-ws":
        return server + ["--reverse"], client + [
            url, f"R:127.0.0.1:{REVERSE_PORT}:127.0.0.1:{PEER_PORT}"
        ]
    if kind == "reverse-socks":
        return server + ["--reverse"], client + [url, f"R:127.0.0.1:{REVERSE_SOCKS_PORT}:socks"]
    if kind in ("udp", "quic-udp"):
        # iperf3 needs its TCP control connection beside the datagrams, on the same port.
        server, client = chisel_commands(binary, kind.replace("udp", "ws"), server_ip, domain)
        local = f"127.0.0.1:{IPERF_PORT}:{server_ip}:{IPERF_PORT}"
        return server, client[:-1] + [local, f"{local}/udp"]
    quic = kind.startswith("quic-") or kind == "vpn-l3"
    carrier = kind.removeprefix("quic-")
    if quic or carrier.startswith("vpn-") or variant:
        server += ["--extended", "--extension-domain", domain]
        client += ["--extended", "--extension-domain", domain]
    if variant == "require-pq":
        server += ["--require-pq"]
        client += ["--require-pq"]
    if quic:
        server += ["--quic"]
        client += ["--quic"]
    if carrier == "ws":
        return server, client + [url, f"127.0.0.1:7001:{server_ip}:{PEER_PORT}"]
    if carrier == "socks":
        return server + ["--socks5"], client + [url, "127.0.0.1:1080:socks"]
    if carrier == "vpn-l3":
        tun = ["--vpn-tun-fd", str(TUN_FD)]
        server += ["--vpn", "--vpn-l3", "--identities", identities, "--vpn-pool", TUN_POOL6, *tun]
        return server, client + ["--identity", identity, "--vpn-l3", "strict", *tun, url]
    if carrier in ("vpn-socks", "vpn-tun"):
        server += ["--vpn", "--identities", identities]
        if carrier == "vpn-tun":
            # The client's fixed address must lie in the pool, which defaults to another /16.
            server += ["--vpn-pool", f"{TUN_ADDR.rsplit('.', 1)[0]}.0/24"]
        device = ["--vpn-socks", "127.0.0.1:1081"] if carrier == "vpn-socks" else ["--vpn-tun-fd", str(TUN_FD)]
        return server, client + ["--identity", identity, *device, url]
    raise ValueError(kind)


def identities_json(public_key, peer_ip, address4=None, address6=None):
    """An identities file whose one client key may use the VPN to reach only the peer, from
    a fixed address when given; an IPv6 peer is the L3 mode's."""
    v6 = ":" in peer_ip
    vpn = {"allow": [f"{peer_ip}/{128 if v6 else 32}"]}
    if address4:
        vpn["address4"] = address4
    if address6:
        vpn["address6"] = address6
    if v6:
        vpn["l3"] = True
    return {"bench": {"keys": [public_key], "remotes": ["*"], "vpn": vpn}}


# What makes a classical build: the one place each key exchange preference comes from. A source
# that no longer holds it fails the build rather than measuring the hybrid exchange twice.
CLASSICAL = {
    "ssh.rs": (
        "        ..Preferred::DEFAULT\n",
        """        kex: Cow::Borrowed(&[
            russh::kex::CURVE25519,
            russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        ..Preferred::DEFAULT
""",
    ),
    "quic.rs": (
        "Arc::new(aws_lc_rs::default_provider())",
        "Arc::new(CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519], "
        "..aws_lc_rs::default_provider() })",
    ),
}


def classical_source(text, name):
    """crates/tunnel/src/<name> without the hybrid post-quantum key exchange."""
    old, new = CLASSICAL[name]
    if text.count(old) != 1:
        raise ValueError(f"{name}: expected `{old.strip()}` exactly once; update CLASSICAL")
    return text.replace(old, new)


def kex_from_log(log):
    """The SSH key exchange the client says it agreed, or None."""
    found = re.findall(r"SSH key exchange: (\S+)", log)
    return found[-1] if found else None


def quic_state(log):
    """True once the client says QUIC is up, None while it has said nothing; an error if it
    fell back to the websocket path, whose numbers must not pass for QUIC's."""
    if QUIC_DOWN in log:
        raise RuntimeError(log[log.index(QUIC_DOWN) :].splitlines()[0])
    return True if QUIC_UP in log else None


# ---- namespaces and processes ------------------------------------------------------------


def ssh_key(path):
    """An unencrypted ed25519 key at path (made once); the path."""
    if not Path(path).exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path))
    return Path(path)


def run(*argv, check=True, **kw):
    try:
        return subprocess.run(list(argv), check=check, capture_output=True, text=True, **kw)
    except subprocess.CalledProcessError as e:
        # The report shows only this text, so it carries the command's own complaint.
        why = (e.stderr or "").strip()
        raise RuntimeError(f"{e}{': ' + why if why else ''}") from e


def ns_argv(ns, argv):
    return ["ip", "netns", "exec", ns] + list(argv)


def setup_topology(netem):
    teardown_topology()
    run("ip", "netns", "add", NS_CLIENT)
    run("ip", "netns", "add", NS_SERVER)
    run("ip", "link", "add", "name", "vbc0", "type", "veth", "peer", "name", "vbs0")
    run("ip", "link", "set", "vbc0", "netns", NS_CLIENT)
    run("ip", "link", "set", "vbs0", "netns", NS_SERVER)
    for ns, dev, ip in ((NS_CLIENT, "vbc0", CLIENT_IP), (NS_SERVER, "vbs0", SERVER_IP)):
        run("ip", "-n", ns, "addr", "add", f"{ip}/24", "dev", dev)
        run("ip", "-n", ns, "link", "set", dev, "up")
        run("ip", "-n", ns, "link", "set", "lo", "up")
        if netem.args():
            run("ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", *netem.args())
    add_vpn_peer_address()


def add_vpn_peer_address():
    run("ip", "-n", NS_SERVER, "addr", "add", f"{VPN_PEER_IP}/32", "dev", "lo")
    run("ip", "-n", NS_SERVER, "addr", "add", f"{VPN_PEER6}/128", "dev", "lo")


TUN_MTU, TUN_JUMBO_MTU = 1400, 9000


# The ways each TUN mode's device is opened besides the plain one (see tun_options).
TUN_VARIANTS = {"vpn-tun": ["offload", "helper", "jumbo"], "vpn-l3": ["offload"]}


def tun_options(variant):
    """(offloaded frames, device MTU) of a vpn-tun variant: "offload" opens the device with
    IFF_VNET_HDR, "jumbo" does too and raises the MTU, which the client's TCP follows
    (crs-obsp), and "helper" has chisel-tun-helper open it with IFF_VNET_HDR (crs-6jii)."""
    offload = variant in ("offload", "jumbo", "helper")
    return offload, TUN_JUMBO_MTU if variant == "jumbo" else TUN_MTU


def setup_tun(mtu=TUN_MTU):
    """The persistent TUN device the client attaches to, with its address and the one route."""
    run("ip", "-n", NS_CLIENT, "tuntap", "add", "dev", TUN_DEV, "mode", "tun")
    run("ip", "-n", NS_CLIENT, "addr", "add", f"{TUN_ADDR}/32", "dev", TUN_DEV)
    run("ip", "-n", NS_CLIENT, "link", "set", TUN_DEV, "mtu", str(mtu), "up")
    run("ip", "-n", NS_CLIENT, "route", "add", f"{VPN_PEER_IP}/32", "dev", TUN_DEV)


def setup_l3_tuns(mtu=TUN_MTU):
    """The L3 mode's two persistent TUNs: the client's, with its address and the route to the
    peer, and the server's, with the route to the pool. The peer is the server's own address,
    so nothing is forwarded."""
    for ns in (NS_CLIENT, NS_SERVER):
        run("ip", "-n", ns, "tuntap", "add", "dev", TUN_DEV, "mode", "tun")
        run("ip", "-n", ns, "link", "set", TUN_DEV, "mtu", str(mtu), "up")
    run("ip", "-n", NS_CLIENT, "addr", "add", f"{TUN_ADDR6}/128", "dev", TUN_DEV, "nodad")
    run("ip", "-n", NS_CLIENT, "route", "add", f"{VPN_PEER6}/128", "dev", TUN_DEV)
    run("ip", "-n", NS_SERVER, "route", "add", TUN_POOL6, "dev", TUN_DEV)


def tunexec_argv(client, offload, helper=None):
    """The launcher command that opens the TUN device and becomes `client`: with `offload`,
    the device carries offloaded frames (IFF_VNET_HDR), which is how the client is asked for
    them (crs-obsp); with `helper`, the socket of a chisel-tun-helper that opens the device
    instead of the launcher (crs-6jii)."""
    return [
        sys.executable, HERE, "tunexec", *(["--vnet-hdr"] if offload else []),
        *(["--helper", helper] if helper else []), "--", *client,
    ]


def helper_argv(binary, sock):
    """chisel-tun-helper serving this uid only, and only the bench's device."""
    return [binary, "--allow-uid", str(os.getuid()), "--socket", sock, "--tun-prefix", TUN_DEV]


def helper_reply(sock):
    """One reply line of the helper and the descriptor that came with it, if any."""
    line, fd = b"", None
    while not line.endswith(b"\n"):
        data, fds, _, _ = socket.recv_fds(sock, 1, 1)
        if not data:
            raise RuntimeError("the helper closed the connection")
        line, fd = line + data, fd if fd is not None else (fds[0] if fds else None)
    return line.decode().rstrip("\n"), fd


def helper_open_tun(sock, name, mtu):
    """Ask the helper on the connected `sock` for the TUN `name` with offloaded frames, as
    Helper::open_tun_offloaded does: hello first, so an older helper is asked nothing else."""
    sock.sendall(b"hello 2\n")
    reply, _ = helper_reply(sock)
    if reply == "err unknown command":
        raise RuntimeError("the helper speaks protocol 1: upgrade chisel-tun-helper")
    if not reply.startswith("ok ") or "vnet-hdr" not in reply.split()[2:]:
        raise RuntimeError(f"the helper does not offer offloaded frames: {reply!r}")
    sock.sendall(f"open-tun {name} {mtu} vnet-hdr\n".encode())
    reply, fd = helper_reply(sock)
    if reply != "ok vnet-hdr" or fd is None:
        if fd is not None:
            os.close(fd)
        raise RuntimeError(f"the helper's descriptor is not in frame mode vnet-hdr: {reply!r}")
    return fd


def exec_with_tun(argv, offload=False, helper=None):
    """Open the TUN device on descriptor TUN_FD and become `argv`, which inherits it. With
    `helper`, chisel-tun-helper on that socket opens it (offloaded)."""
    if helper:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(helper)
            fd = helper_open_tun(sock, TUN_DEV, TUN_MTU)
    else:
        fd = os.open("/dev/net/tun", os.O_RDWR)
        IFF_TUN, IFF_NO_PI, IFF_VNET_HDR, TUNSETIFF = 0x0001, 0x1000, 0x4000, 0x400454CA
        flags = IFF_TUN | IFF_NO_PI | (IFF_VNET_HDR if offload else 0)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", TUN_DEV.encode(), flags))
    if fd != TUN_FD:
        os.dup2(fd, TUN_FD)
        os.close(fd)
    os.set_inheritable(TUN_FD, True)
    os.execv(argv[0], argv)


def teardown_topology():
    for ns in (NS_CLIENT, NS_SERVER):
        run("ip", "netns", "delete", ns, check=False)


@dataclass
class Procs:
    """The processes of one run, each in its own session so a stop reaches its children."""

    items: list = field(default_factory=list)
    logdir: Path = Path(".")

    def spawn(self, ns, argv, name):
        log = open(self.logdir / f"{name}.log", "ab")
        proc = subprocess.Popen(
            ns_argv(ns, argv) if ns else argv,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        self.items.append(proc)
        return proc

    def stop(self, procs=None):
        for proc in list(procs if procs is not None else self.items):
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
        for proc in list(procs if procs is not None else self.items):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
            if proc in self.items:
                self.items.remove(proc)


def wait_listen(ns, host, port, timeout=15):
    """Wait until host:port accepts, as seen from namespace ns."""
    r = run(*ns_argv(ns, [sys.executable, HERE, "waitport", host, str(port), str(timeout)]), check=False)
    return r.returncode == 0


def busy_seconds():
    """The whole host's busy CPU time so far, in seconds."""
    fields = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    user, nice, system, idle, iowait, irq, softirq, steal = fields[:8]
    return (user + nice + system + irq + softirq + steal) / os.sysconf("SC_CLK_TCK")


def group_rss_kb(pgids):
    """The resident memory of every process whose process group is in pgids."""
    total = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
            pgrp = int(stat.rsplit(")", 1)[1].split()[2])
            if pgrp not in pgids:
                continue
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1])
        except (OSError, ValueError, IndexError):
            continue
    return total


class RssSampler(threading.Thread):
    """The peak resident memory of some process groups, sampled while a run goes on."""

    def __init__(self, pgids):
        super().__init__(daemon=True)
        self.pgids, self.peak, self._stop_event = set(pgids), 0, threading.Event()

    def run(self):
        while not self._stop_event.is_set():
            self.peak = max(self.peak, group_rss_kb(self.pgids))
            time.sleep(0.25)

    def finish(self):
        self._stop_event.set()
        self.join()
        return self.peak


# ---- the contenders ----------------------------------------------------------------------


@dataclass
class Tunnel:
    """A tunnel that is up: how to reach the peer through it, when its client side started, and
    the processes whose memory it costs."""

    via: tuple
    target: tuple
    t0: float
    pids: list = field(default_factory=list)
    # The namespace it is measured from: the client's, but the server's for a reverse link.
    ns: str = NS_CLIENT
    undo: Callable = lambda: None
    # A chisel tunnel's client, so its handshake can be timed from fresh starts.
    client: object = None
    client_argv: list = field(default_factory=list)
    client_log: object = None
    quic: bool = False
    # Waits for a path that comes up after the first start (QUIC, Tailscale's direct path) and
    # returns when the tunnel first worked; check() runs after the measurement.
    settle: Callable = lambda: None
    check: Callable = lambda: None


@dataclass
class Env:
    work: Path
    procs: Procs
    chisel_rs: str
    chisel_go: str
    domain: str
    chisel_classical: str = ""
    chisel_base: str = ""  # the build gated rows are measured against (vpn_perf.py)
    side: str = ""  # which of a row's gate measurements this is, for its logs
    tun_helper: str = ""  # chisel-tun-helper, for the vpn-tun +helper row
    headscale: str = ""
    tailscale_dir: str = ""
    profile: str = ""
    wait: float = 30
    probe: float = 0.3
    keep: list = field(default_factory=list)  # the peer, which outlives every contender
    flame: object = None  # a vpn_flame.Recorder, to profile the chisel processes


def peer_target():
    return (SERVER_IP, PEER_PORT)


# The links measured from the server's namespace: a reverse remote listens there, and reaches
# the peer beside the client, so the measured path crosses the link once (crs-y8to).
MEASURED_FROM = {"reverse-ws": NS_SERVER, "reverse-socks": NS_SERVER}


def peer_spawns(iperf3=False):
    """(namespace, argv) of the peers: one behind the server, and one beside the client for the
    reverse links; with `iperf3`, its server behind the server too, for the UDP rows."""
    argv = [sys.executable, HERE, "peer", "--port", str(PEER_PORT)]
    spawns = [(NS_SERVER, argv), (NS_CLIENT, argv)]
    if iperf3:
        spawns.append((NS_SERVER, ["iperf3", "-s", "-p", str(IPERF_PORT)]))
    return spawns


# What the VPN modes with a TUN reach (the other carriers reach the server's own address), and
# the client's fixed address there, as `identities_json` takes it.
TUN_PEERS = {"vpn-tun": VPN_PEER_IP, "vpn-l3": VPN_PEER6}
TUN_ADDRESSES = {"vpn-tun": {"address4": TUN_ADDR}, "vpn-l3": {"address6": TUN_ADDR6}}


def with_tuns(kind, variant, server, client, helper=None):
    """(server argv, client argv) with the TUN devices of `kind` set up, each end that has one
    behind the launcher that opens it (the client's, with `helper`, chisel-tun-helper's)."""
    if kind not in TUN_PEERS:
        return server, client
    offload, mtu = tun_options(variant)
    if kind == "vpn-l3":
        setup_l3_tuns(mtu)
        server = tunexec_argv(server, offload)
    else:
        setup_tun(mtu)
    return server, tunexec_argv(client, offload, helper)


def start_tun_helper(env):
    """Start chisel-tun-helper in the client's namespace; its socket, once it listens."""
    if not env.tun_helper:
        raise RuntimeError("no chisel-tun-helper (--tun-helper)")
    sock = str(env.work / "tun-helper.sock")
    if os.path.exists(sock):
        os.unlink(sock)
    env.procs.spawn(NS_CLIENT, helper_argv(env.tun_helper, sock), f"{env.profile}-tun-helper")
    deadline = time.time() + 10
    while not os.path.exists(sock):
        if time.time() > deadline:
            raise RuntimeError("chisel-tun-helper did not listen")
        time.sleep(0.05)
    return sock


def chisel_contender(binary_attr, kind, variant=""):
    def start(env):
        binary = env.chisel_classical if variant == "classical" else getattr(env, binary_attr)
        if not binary:
            raise RuntimeError("no classical chisel-rs build (--chisel-classical)")
        identities = identity = None
        peer = SERVER_IP
        if kind == "vpn-socks" or kind in TUN_PEERS:
            peer = TUN_PEERS.get(kind, SERVER_IP)
            identity = str(ssh_key(env.work / "chisel-key"))
            identities = str(env.work / "identities.json")
            public = Path(identity + ".pub").read_text().strip()
            fixed = identities_json(public, peer, **TUN_ADDRESSES.get(kind, {}))
            Path(identities).write_text(json.dumps(fixed))
        tls = None
        if kind == "wss":
            key, cert = tls_cert(env)
            tls = (str(key), str(cert))
        server, client = chisel_commands(
            binary, kind, SERVER_IP, env.domain, identities, identity, variant, tls
        )
        helper = start_tun_helper(env) if (kind, variant) == ("vpn-tun", "helper") else None
        server, client = with_tuns(kind, variant, server, client, helper)
        # A log of its own per measurement: the QUIC and kex lines are read back from it.
        parts = (env.profile, binary_attr, kind, variant, env.side)
        tag = "-".join(p for p in parts if p)
        s = env.procs.spawn(NS_SERVER, server, f"{tag}-server")
        if not wait_listen(NS_SERVER, SERVER_IP, 8080):
            raise RuntimeError("the chisel server did not listen")
        t0 = time.time()
        c = env.procs.spawn(NS_CLIENT, client, f"{tag}-client")
        if kind in ("ws", "quic-ws", "wss"):
            via, target = ("direct", None), ("127.0.0.1", 7001)
        elif kind in ("udp", "quic-udp"):
            via, target = ("direct", None), ("127.0.0.1", IPERF_PORT)
        elif kind == "reverse-ws":
            via, target = ("direct", None), ("127.0.0.1", REVERSE_PORT)
        elif kind == "reverse-socks":
            via, target = ("socks", ("127.0.0.1", REVERSE_SOCKS_PORT)), ("127.0.0.1", PEER_PORT)
        elif kind in TUN_PEERS:
            via, target = ("direct", None), (TUN_PEERS[kind], PEER_PORT)
        else:
            port = 1081 if kind == "vpn-socks" else 1080
            via, target = ("socks", ("127.0.0.1", port)), peer_target()
        log = env.procs.logdir / f"{tag}-client.log"
        quic = {}
        if kind.startswith("quic-"):
            quic = {
                "settle": lambda: wait_quic(log, env.wait),
                # Still up at the end: not a fallback half-way through the measurement.
                "check": lambda: quic_state(read_log(log)),
                "quic": True,
            }
        ns = MEASURED_FROM.get(kind, NS_CLIENT)
        if ns != NS_CLIENT:
            # Fresh-start handshakes relaunch the client where it is measured from, which for a
            # reverse link is the other side: its connect time alone is reported.
            return Tunnel(via, target, t0, [s.pid, c.pid], ns=ns)
        return Tunnel(
            via, target, t0, [s.pid, c.pid], client=c, client_argv=client, client_log=log, **quic
        )

    return start


def wait_socket(path, timeout=15):
    deadline = time.time() + timeout
    while not Path(path).exists():
        if time.time() > deadline:
            raise RuntimeError(f"{path} did not appear within {timeout}s")
        time.sleep(0.1)


def tailscale_contender(mode, derp=False):
    """Two tailscaled joined to a headscale beside them. derp: UDP between the namespaces is
    dropped, which leaves the relay (over TCP) as the only path."""

    def start(env):
        if not env.headscale or not env.tailscale_dir:
            raise RuntimeError("no --headscale and --tailscale-dir")
        tailscale = str(Path(env.tailscale_dir) / "tailscale")
        tailscaled = str(Path(env.tailscale_dir) / "tailscaled")
        work = env.work / f"ts-{env.profile}-{mode}{'-derp' if derp else ''}"
        work.mkdir()
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(work / "tls.key"), "-out", str(work / "tls.crt"), "-days", "2",
            "-subj", "/CN=headscale", "-addext", f"subjectAltName=IP:{SERVER_IP}")
        config = work / "headscale.yaml"
        config.write_text(ts.headscale_config(work, SERVER_IP))
        # tailscaled wants a route out of its namespace to call the network up; this one leads
        # to the other namespace and no further.
        run("ip", "-n", NS_CLIENT, "route", "add", "default", "via", SERVER_IP, check=False)
        run("ip", "-n", NS_SERVER, "route", "add", "default", "via", CLIENT_IP, check=False)
        drops = [["OUTPUT", "-d", SERVER_IP], ["INPUT", "-s", SERVER_IP]] if derp else []
        for chain, flag, address in drops:
            run(*ns_argv(NS_CLIENT, ["iptables", "-A", chain, "-p", "udp", flag, address, "-j", "DROP"]))

        def undo():
            for chain, flag, address in drops:
                run(*ns_argv(NS_CLIENT, ["iptables", "-D", chain, "-p", "udp", flag, address, "-j", "DROP"]),
                    check=False)

        tag = work.name
        h = env.procs.spawn(NS_SERVER, [env.headscale, "serve", "-c", str(config)], f"{tag}-headscale")
        if not wait_listen(NS_SERVER, SERVER_IP, ts.PORT):
            raise RuntimeError("headscale did not listen")
        headscale = [env.headscale, "-c", str(config)]
        user = json.loads(run(*headscale, "users", "create", "bench", "-o", "json").stdout)["id"]
        key = json.loads(
            run(*headscale, "preauthkeys", "create", "--user", str(user), "--reusable", "-o", "json").stdout
        )["key"]

        def join(side, ns, hostname):
            state = work / side
            daemon = env.procs.spawn(ns, ts.tailscaled_argv(
                tailscaled, state, mode, work / "tls.crt", side,
                ts.SOCKS_PORT if side == "client" else None,
            ), f"{tag}-{side}")
            wait_socket(f"{state}.sock")
            run(*ns_argv(ns, ts.up_argv(tailscale, f"{state}.sock", SERVER_IP, key, hostname)))
            return daemon

        s = join("server", NS_SERVER, "server")
        peer = run(tailscale, f"--socket={work / 'server'}.sock", "ip", "-4").stdout.strip()
        t0 = time.time()
        c = join("client", NS_CLIENT, "client")
        sock = f"{work / 'client'}.sock"
        cli = [tailscale, f"--socket={sock}"]

        def ping(direct):
            return run(*ns_argv(NS_CLIENT, ts.ping_argv(tailscale, sock, peer, direct)), check=False)

        def settle():
            # The first pong, by any path, is when the tunnel first worked; a direct path is
            # then waited for, so the throughput is not measured through the relay.
            deadline = time.time() + env.wait
            while ping(direct=False).returncode != 0:
                if time.time() > deadline:
                    raise RuntimeError(f"no pong from the peer within {env.wait:g}s")
            first = time.time()
            if not derp:
                ping(direct=True)  # check() says if none came
            return first

        def check():
            took = ts.peer_path(run(*cli, "status", "--json").stdout)
            want = "derp" if derp else "direct"
            if took != want:
                raise RuntimeError(f"the path was {took}, not {want}")

        via = ("socks", ("127.0.0.1", ts.SOCKS_PORT)) if mode == "userspace" else ("direct", None)
        return Tunnel(via, (peer, PEER_PORT), t0, [h.pid, s.pid, c.pid], undo=undo,
                      settle=settle, check=check)

    return start


def start_wireguard(env):
    keys = {}
    for side in ("server", "client"):
        private = run("wg", "genkey").stdout.strip()
        public = run("wg", "pubkey", input=private + "\n").stdout.strip()
        keys[side] = (private, public)
    addrs = {"server": "10.100.0.1", "client": "10.100.0.2"}
    for side, ns, other in (("server", NS_SERVER, "client"), ("client", NS_CLIENT, "server")):
        run("ip", "-n", ns, "link", "add", "wg0", "type", "wireguard")
        # The interface's options come first: after `peer KEY` every word is a peer option.
        # The private key goes in on stdin: wg got "fopen: Permission denied" on a key file.
        settings = ["wg", "set", "wg0", "private-key", "/dev/stdin"]
        if side == "server":
            settings += ["listen-port", "51820"]
        settings += ["peer", keys[other][1], "allowed-ips", f"{addrs[other]}/32"]
        if side == "client":
            settings += ["endpoint", f"{SERVER_IP}:51820"]
        run(*ns_argv(ns, settings), input=keys[side][0] + "\n")
        run("ip", "-n", ns, "addr", "add", f"{addrs[side]}/24", "dev", "wg0")
        run("ip", "-n", ns, "link", "set", "wg0", "mtu", "1420", "up")
    return Tunnel(("direct", None), ("10.100.0.1", PEER_PORT), time.time())


BORINGTUN = {"server": "wgbs", "client": "wgbc"}
WG_USER = {"server": "10.102.0.1", "client": "10.102.0.2"}


def boringtun_argv(dev):
    """boringtun's userspace WireGuard on a TUN named dev, kept in the foreground; it stays
    root, as the wg tool configures it through a socket only root may use."""
    return ["boringtun-cli", "--foreground", "--disable-drop-privileges", dev]


def start_boringtun(env):
    """WireGuard in userspace: boringtun at each end, configured with wg as the kernel's is."""
    keys = {}
    for side in ("server", "client"):
        private = run("wg", "genkey").stdout.strip()
        keys[side] = (private, run("wg", "pubkey", input=private + "\n").stdout.strip())
    pids = []
    for side, ns in (("server", NS_SERVER), ("client", NS_CLIENT)):
        dev = BORINGTUN[side]
        pids.append(env.procs.spawn(ns, boringtun_argv(dev), f"boringtun-{side}").pid)
        wait_link(ns, dev, env.wait)
    t0 = time.time()
    for side, ns, other in (("server", NS_SERVER, "client"), ("client", NS_CLIENT, "server")):
        dev = BORINGTUN[side]
        settings = ["wg", "set", dev, "private-key", "/dev/stdin"]
        if side == "server":
            settings += ["listen-port", "51821"]
        settings += ["peer", keys[other][1], "allowed-ips", f"{WG_USER[other]}/32"]
        if side == "client":
            settings += ["endpoint", f"{SERVER_IP}:51821"]
        run(*ns_argv(ns, settings), input=keys[side][0] + "\n")
        run("ip", "-n", ns, "addr", "add", f"{WG_USER[side]}/24", "dev", dev)
        run("ip", "-n", ns, "link", "set", dev, "mtu", "1420", "up")
    return Tunnel(("direct", None), (WG_USER["server"], PEER_PORT), t0, pids)


IPSEC_INNER = {"server": "10.103.0.1", "client": "10.103.0.2"}


def ipsec_spi(src):
    """The SA's SPI, from its sender's address, so each end names both SAs alike."""
    return f"0x{0x1000 + int(src.rsplit('.', 1)[1]):x}"


def ipsec_commands(local, remote, local_inner, remote_inner, key_hex):
    """One end's ESP tunnel, in kernel xfrm with static keys (AES-GCM, as IKE would agree):
    the SA each way, the policies that send the inner addresses through them, and the inner
    address and its route. Run inside that end's namespace."""
    aead = ["aead", "rfc4106(gcm(aes))", f"0x{key_hex}", "128"]
    out = []
    for src, dst in ((local, remote), (remote, local)):
        out.append(["ip", "xfrm", "state", "add", "src", src, "dst", dst, "proto", "esp",
                    "spi", ipsec_spi(src), "reqid", "1", "mode", "tunnel", *aead])
    for direction, src, dst, outer in (
        ("out", local_inner, remote_inner, (local, remote)),
        ("in", remote_inner, local_inner, (remote, local)),
    ):
        out.append(["ip", "xfrm", "policy", "add", "src", f"{src}/32", "dst", f"{dst}/32",
                    "dir", direction, "tmpl", "src", outer[0], "dst", outer[1], "proto", "esp",
                    "reqid", "1", "mode", "tunnel"])
    out.append(["ip", "addr", "add", f"{local_inner}/32", "dev", "lo"])
    out.append(["ip", "route", "add", f"{remote_inner}/32", "via", remote, "src", local_inner])
    return out


def start_ipsec(env):
    key = os.urandom(20).hex()  # AES-128 key and 4-byte salt
    ends = {"server": (NS_SERVER, SERVER_IP, CLIENT_IP), "client": (NS_CLIENT, CLIENT_IP, SERVER_IP)}

    def undo():
        for ns, _, _ in ends.values():
            for what in ("state", "policy"):
                run("ip", "-n", ns, "xfrm", what, "flush", check=False)
        for side, (ns, _, _) in ends.items():
            run("ip", "-n", ns, "addr", "del", f"{IPSEC_INNER[side]}/32", "dev", "lo", check=False)

    t0 = time.time()
    try:
        for side, other in (("server", "client"), ("client", "server")):
            ns, local, remote = ends[side]
            for argv in ipsec_commands(local, remote, IPSEC_INNER[side], IPSEC_INNER[other], key):
                run(*ns_argv(ns, argv))
    except Exception:
        undo()
        raise
    return Tunnel(("direct", None), (IPSEC_INNER["server"], PEER_PORT), t0, undo=undo)


def offer_identities(offerer_key, consumer_key, peer_ip):
    """The reverse VPN's identities: `lab` offers the peer, and `bench` may reach it only
    through lab's offer, so every packet crosses the server's hub."""
    to = f"{peer_ip}/32"
    return {
        "lab": {"keys": [offerer_key], "remotes": ["*"], "vpn": {"offer": [{"to": to}]}},
        "bench": {"keys": [consumer_key], "remotes": ["*"],
                  "vpn": {"reach": [{"from": "lab", "to": to}]}},
    }


def offer_commands(binary, server_ip, domain, identities, offerer, consumer):
    """(server, offerer, consumer) argv of the reverse VPN: the offerer runs beside the peer and
    offers it; the consumer reaches it with the VPN's userspace SOCKS proxy."""
    url = f"http://{server_ip}:8080"
    ext = ["--extended", "--extension-domain", domain]
    server = [binary, "server", "--port", "8080", *ext, "--vpn", "--vpn-offer",
              "--identities", identities]
    offering = [binary, "client", *ext, "--identity", offerer,
                "--vpn-offer", f"{VPN_PEER_IP}/32", url]
    consuming = [binary, "client", *ext, "--identity", consumer,
                 "--vpn-socks", "127.0.0.1:1081", url]
    return server, offering, consuming


def start_vpn_offer(env):
    keys = {who: str(ssh_key(env.work / f"chisel-{who}")) for who in ("lab", "bench")}
    public = {who: Path(k + ".pub").read_text().strip() for who, k in keys.items()}
    identities = env.work / "offer-identities.json"
    identities.write_text(json.dumps(offer_identities(public["lab"], public["bench"], VPN_PEER_IP)))
    server, offering, consuming = offer_commands(
        env.chisel_rs, SERVER_IP, env.domain, str(identities), keys["lab"], keys["bench"]
    )
    tag = f"{env.profile}-chisel_rs-vpn-offer"
    s = env.procs.spawn(NS_SERVER, server, f"{tag}-server")
    if not wait_listen(NS_SERVER, SERVER_IP, 8080):
        raise RuntimeError("the chisel server did not listen")
    o = env.procs.spawn(NS_SERVER, offering, f"{tag}-offerer")
    t0 = time.time()
    c = env.procs.spawn(NS_CLIENT, consuming, f"{tag}-client")
    return Tunnel(("socks", ("127.0.0.1", 1081)), (VPN_PEER_IP, PEER_PORT), t0,
                  [s.pid, o.pid, c.pid])


def tls_cert(env):
    """The chisel server's TLS key and certificate, for its address (crs-y8to)."""
    key, cert = env.work / "tls.key", env.work / "tls.crt"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=chisel bench",
        "-addext", f"subjectAltName=IP:{SERVER_IP}",
        # An end-entity certificate: rustls refuses a CA one as the server's (CaUsedAsEndEntity).
        "-addext", "basicConstraints=critical,CA:FALSE", "-days", "2")
    return key, cert


def openssl_cert(env, name):
    key, cert = env.work / f"{name}.key", env.work / f"{name}.crt"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", str(key), "-out", str(cert), "-subj", f"/CN={name}", "-days", "2")
    out = run("openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256").stdout
    return key, cert, out.split("=", 1)[1].strip()


def start_openvpn(proto):
    def start(env):
        skey, scert, sfp = openssl_cert(env, f"ovpn-server-{proto}")
        ckey, ccert, cfp = openssl_cert(env, f"ovpn-client-{proto}")
        common = ["--dev", "tun", "--dev-type", "tun", "--verb", "3", "--dh", "none",
                  "--data-ciphers", "AES-256-GCM", "--disable-dco"]
        server = ["openvpn", *common, "--tls-server", "--ifconfig", "10.101.0.1", "10.101.0.2",
                  "--cert", str(scert), "--key", str(skey), "--peer-fingerprint", cfp,
                  "--proto", "tcp-server" if proto == "tcp" else "udp",
                  "--local", SERVER_IP, "--port", "1194"]
        client = ["openvpn", *common, "--tls-client", "--ifconfig", "10.101.0.2", "10.101.0.1",
                  "--cert", str(ccert), "--key", str(ckey), "--peer-fingerprint", sfp,
                  "--proto", "tcp-client" if proto == "tcp" else "udp",
                  "--remote", SERVER_IP, "1194", "--nobind"]
        s = env.procs.spawn(NS_SERVER, server, f"openvpn-{proto}-server")
        time.sleep(1.5)
        t0 = time.time()
        c = env.procs.spawn(NS_CLIENT, client, f"openvpn-{proto}-client")
        return Tunnel(("direct", None), ("10.101.0.1", PEER_PORT), t0, [s.pid, c.pid])

    return start


def sshd_argv(hostkey, authorized):
    """OpenSSH's server on SERVER_IP:2222 for the bench's one key, allowing point-to-point
    tunnels (ssh -w)."""
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    return [sshd, "-D", "-e", "-h", str(hostkey), "-p", "2222", "-o", f"ListenAddress={SERVER_IP}",
            "-o", f"AuthorizedKeysFile={authorized}", "-o", "StrictModes=no",
            "-o", "PidFile=none", "-o", "UsePAM=no", "-o", "PermitRootLogin=yes",
            "-o", "PasswordAuthentication=no", "-o", "PermitTunnel=point-to-point"]


def ssh_tun_argv(key, user):
    """ssh -w: a point-to-point TUN, tun0 at each end."""
    return ["ssh", "-N", "-w", "0:0", "-o", "Tunnel=point-to-point", "-p", "2222", "-i", str(key),
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", f"{user}@{SERVER_IP}"]


def ssh_server(env):
    """sshd up behind the server for the bench's key: (its process, the key, the user)."""
    key = ssh_key(env.work / "ssh-key")
    hostkey = ssh_key(env.work / "ssh-host")
    authorized = env.work / "authorized_keys"
    shutil.copy(str(key) + ".pub", authorized)
    os.chmod(authorized, 0o600)
    Path("/run/sshd").mkdir(exist_ok=True)
    user = os.environ.get("USER") or run("id", "-un").stdout.strip()
    s = env.procs.spawn(NS_SERVER, sshd_argv(hostkey, authorized), "ssh-server")
    if not wait_listen(NS_SERVER, SERVER_IP, 2222):
        raise RuntimeError("sshd did not listen")
    return s, key, user


def wait_link(ns, dev, timeout=15):
    deadline = time.time() + timeout
    while run("ip", "-n", ns, "link", "show", dev, check=False).returncode != 0:
        if time.time() > deadline:
            raise RuntimeError(f"{dev} did not appear in {ns} within {timeout}s")
        time.sleep(0.1)


SSH_TUN = {"server": "10.104.0.1", "client": "10.104.0.2"}


def start_ssh_tun(env):
    s, key, user = ssh_server(env)
    t0 = time.time()
    c = env.procs.spawn(NS_CLIENT, ssh_tun_argv(key, user), "ssh-tun-client")
    for side, ns, other in (("server", NS_SERVER, "client"), ("client", NS_CLIENT, "server")):
        wait_link(ns, "tun0", env.wait)
        run("ip", "-n", ns, "addr", "add", SSH_TUN[side], "peer", SSH_TUN[other], "dev", "tun0")
        run("ip", "-n", ns, "link", "set", "tun0", "up")
    return Tunnel(("direct", None), (SSH_TUN["server"], PEER_PORT), t0, [s.pid, c.pid])


def start_ssh_socks(env):
    s, key, user = ssh_server(env)
    t0 = time.time()
    client = ["ssh", "-N", "-D", "127.0.0.1:1082", "-p", "2222", "-i", str(key),
              "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
              "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", f"{user}@{SERVER_IP}"]
    c = env.procs.spawn(NS_CLIENT, client, "ssh-client")
    return Tunnel(("socks", ("127.0.0.1", 1082)), peer_target(), t0, [s.pid, c.pid])


@dataclass
class Contender:
    name: str
    start: Callable
    needs: tuple = ()  # binaries this contender runs
    measure: str = "tcp"  # or "udp": iperf3 at the profile's offered load (crs-y8to)


def chisel_rs_contenders():
    """Each chisel-rs carrier with the key exchange it negotiates, --require-pq and classical.

    The plain tunnels run without --extended; --require-pq needs it, so they also run with
    --extended alone, which is what their two variants are compared with."""
    modes = [
        ("ws", "ws", ()), ("socks", "socks", ()), ("vpn-socks", "vpn-socks", ("ssh-keygen",)),
        ("quic ws", "quic-ws", ()), ("quic socks", "quic-socks", ()),
        ("vpn-tun", "vpn-tun", ("ssh-keygen",)),
        ("vpn-l3", "vpn-l3", ("ssh-keygen",)),
    ]
    out = []
    for label, kind, needs in modes:
        # The plain tunnels' key exchange variants are compared with --extended alone.
        ext = ["ext"] if kind in ("ws", "socks") else []
        for variant in ["", *TUN_VARIANTS.get(kind, []), *ext, "require-pq", "classical"]:
            name = f"chisel-rs {label}" + (f" +{variant}" if variant else "")
            out.append(Contender(name, chisel_contender("chisel_rs", kind, variant), needs))
    # The other link types are measured as they come, without key exchange variants.
    for label, kind, needs in (
        ("reverse ws", "reverse-ws", ()), ("reverse socks", "reverse-socks", ()),
        ("wss", "wss", ("openssl",)),
    ):
        out.append(Contender(f"chisel-rs {label}", chisel_contender("chisel_rs", kind), needs))
    out.append(Contender("chisel-rs vpn-offer", start_vpn_offer, ("ssh-keygen",)))
    return out


def udp_contenders():
    """The UDP rows: chisel's /udp remotes, and the carriers that take UDP natively."""
    rows = [
        ("chisel-rs udp", chisel_contender("chisel_rs", "udp"), ()),
        ("chisel-rs quic udp", chisel_contender("chisel_rs", "quic-udp"), ()),
        ("chisel-rs vpn-tun udp", chisel_contender("chisel_rs", "vpn-tun"), ("ssh-keygen",)),
        ("chisel-rs vpn-l3 udp", chisel_contender("chisel_rs", "vpn-l3"), ("ssh-keygen",)),
        ("go chisel udp", chisel_contender("chisel_go", "udp"), ()),
        ("wireguard (kernel) udp", start_wireguard, ("wg",)),
        ("tailscale kernel udp", tailscale_contender("kernel"), ("openssl",)),
    ]
    return [Contender(name, start, ("iperf3", *needs), "udp") for name, start, needs in rows]


def contenders():
    return chisel_rs_contenders() + [
        Contender("go chisel ws", chisel_contender("chisel_go", "ws")),
        Contender("go chisel socks", chisel_contender("chisel_go", "socks")),
        Contender("go chisel reverse ws", chisel_contender("chisel_go", "reverse-ws")),
        Contender("go chisel wss", chisel_contender("chisel_go", "wss"), ("openssl",)),
        Contender("wireguard (kernel)", start_wireguard, ("wg",)),
        Contender("wireguard (boringtun userspace)", start_boringtun, ("wg", "boringtun-cli")),
        Contender("ipsec esp (static keys)", start_ipsec, ("ip",)),
        Contender("openvpn udp", start_openvpn("udp"), ("openvpn", "openssl")),
        Contender("openvpn tcp", start_openvpn("tcp"), ("openvpn", "openssl")),
        Contender("ssh socks", start_ssh_socks, ("ssh", "ssh-keygen")),
        Contender("ssh tun", start_ssh_tun, ("ssh", "ssh-keygen")),
    ] + [
        Contender(
            f"tailscale {mode}{' derp' if derp else ''}", tailscale_contender(mode, derp), ("openssl",)
        )
        for mode in ("userspace", "kernel")
        for derp in (False, True)
    ] + udp_contenders()


# The rows that go in the UDP table, failed ones included.
UDP_NAMES = {c.name for c in udp_contenders()}


# ---- running -----------------------------------------------------------------------------


def in_ns(tunnel, command, options, failed):
    """Run this script's `command` against the tunnel's peer from inside the namespace it is
    measured from and return the JSON it prints; `options` end the command line."""
    kind, proxy = tunnel.via
    argv = [sys.executable, HERE, command, "--target", f"{tunnel.target[0]}:{tunnel.target[1]}"]
    if kind == "socks":
        argv += ["--socks", f"{proxy[0]}:{proxy[1]}"]
    r = run(*ns_argv(tunnel.ns, argv + options), check=False)
    if r.returncode != 0:
        raise RuntimeError((r.stderr.strip().splitlines() or [failed])[-1])
    return json.loads(r.stdout)


def measure_in_ns(tunnel, duration, pings, wait, probe):
    options = ["--duration", str(duration), "--pings", str(pings), "--wait", str(wait), "--probe", str(probe)]
    return in_ns(tunnel, "measure", options, "measurement failed")


def handshake_in_ns(tunnel, wait, probe):
    options = ["--wait", str(wait), "--probe", str(probe), "--wait-line", QUIC_UP if tunnel.quic else "", "--", *tunnel.client_argv]
    return in_ns(tunnel, "handshake", options, "handshake timing failed")["median"]


def read_log(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def wait_quic(log, wait):
    """When the client says QUIC is up."""
    deadline = time.time() + wait
    while not quic_state(read_log(log)):
        if time.time() > deadline:
            raise RuntimeError(f"no QUIC data path within {wait:g}s")
        time.sleep(0.01)
    return time.time()


def iperf3_argv(host, offered_mbit, duration, reverse):
    """iperf3's client at a paced UDP load of `offered_mbit` for `duration` seconds, upload, or
    download with `reverse`."""
    argv = ["iperf3", "-c", host, "-p", str(IPERF_PORT), "-u", "-b", f"{offered_mbit:g}M",
            "-t", f"{duration:g}", "-l", str(IPERF_LEN), "-J"]
    return argv + (["-R"] if reverse else [])


def parse_iperf3(text):
    """{mbit delivered, loss_pct, jitter_ms} from an iperf3 -u -J report."""
    report = json.loads(text)
    if report.get("error"):
        raise RuntimeError(f"iperf3: {report['error']}")
    end = report["end"]
    total = end["sum"]
    loss = total.get("lost_percent") or 0.0
    if "sum_received" in end:
        bits = end["sum_received"]["bits_per_second"]
    else:
        bits = total["bits_per_second"] * (1 - loss / 100)
    return {"mbit": bits / 1e6, "loss_pct": loss, "jitter_ms": total.get("jitter_ms")}


def measure_udp(tunnel, offered_mbit, duration, wait):
    """Upload then download through the tunnel at the offered load, once iperf3's server
    answers through it."""
    host = tunnel.target[0]
    up = run(*ns_argv(tunnel.ns, [sys.executable, HERE, "waitport", host, str(IPERF_PORT), str(wait)]),
             check=False)
    if up.returncode != 0:
        raise NoTunnel(f"no answer through the tunnel within {wait:g}s")
    got = {}
    for side, reverse in (("up", False), ("down", True)):
        r = run(*ns_argv(tunnel.ns, iperf3_argv(host, offered_mbit, duration, reverse)), check=False)
        got[side] = parse_iperf3(r.stdout or json.dumps({"error": r.stderr.strip() or "no report"}))
    return got


def run_udp_contender(c, env, duration, wait):
    tunnel = None
    try:
        tunnel = c.start(env)
        tunnel.settle()
        sampler = RssSampler(tunnel.pids)
        sampler.start()
        cpu0 = busy_seconds()
        offered = UDP_OFFERED_MBIT[env.profile]
        got = measure_udp(tunnel, offered, duration, wait)
        cpu = busy_seconds() - cpu0
        rss_kb = sampler.finish()
        tunnel.check()
        return {
            "udp": True,
            "offered_mbit": offered,
            "down_mbit": got["down"]["mbit"],
            "down_loss_pct": got["down"]["loss_pct"],
            "up_mbit": got["up"]["mbit"],
            "up_loss_pct": got["up"]["loss_pct"],
            "jitter_ms": got["down"]["jitter_ms"],
            "cpu_s": cpu,
            "rss_mb": rss_kb / 1024 if rss_kb else None,
        }
    finally:
        if tunnel:
            tunnel.undo()
        env.procs.stop([p for p in env.procs.items if p not in env.keep])
        for ns in (NS_CLIENT, NS_SERVER):
            for dev in ("wg0", "tun0", TUN_DEV, *BORINGTUN.values()):
                run("ip", "-n", ns, "link", "delete", dev, check=False)


def run_contender(c, env, duration, pings, wait):
    if c.measure == "udp":
        return run_udp_contender(c, env, duration, wait)
    tunnel = None
    try:
        tunnel = c.start(env)
        settled = tunnel.settle()
        sampler = RssSampler(tunnel.pids)
        sampler.start()
        if env.flame and tunnel.client_argv:
            for side, pid in zip(("server", "client"), tunnel.pids):
                vpn_flame.wait_exec(pid, os.path.realpath(env.chisel_rs))
                env.flame.start(f"{env.profile} {c.name} {side}", pid)
        cpu0 = busy_seconds()
        got = measure_in_ns(tunnel, duration, pings, wait, env.probe)
        cpu = busy_seconds() - cpu0
        rss_kb = sampler.finish()
        if env.flame:
            env.flame.stop()
        tunnel.check()
        result = {
            "connect_ms": ((settled or got["ready_ts"]) - tunnel.t0) * 1000,
            "latency": summarize_latency(got["latency_ms"]),
            "down_mbit": got["down_mbit"],
            "up_mbit": got["up_mbit"],
            "cpu_s": cpu,
            "rss_mb": rss_kb / 1024 if rss_kb else None,
        }
        if tunnel.client_argv:
            result["kex"] = kex_from_log(read_log(tunnel.client_log))
            env.procs.stop([tunnel.client])
            result["handshake_ms"] = handshake_in_ns(tunnel, wait, env.probe)
        return result
    finally:
        if env.flame:
            env.flame.stop()
        if tunnel:
            tunnel.undo()
        env.procs.stop([p for p in env.procs.items if p not in env.keep])
        for ns in (NS_CLIENT, NS_SERVER):
            for dev in ("wg0", "tun0", TUN_DEV, *BORINGTUN.values()):
                run("ip", "-n", ns, "link", "delete", dev, check=False)


def speeds(result):
    return {k: result[k] for k in ("error", "down_mbit", "up_mbit") if k in result}


def against_base(c, env, result, measure):
    """The row's pairs for the gate: `result`, this build's, beside the baseline's, and both
    again, the other way round, while the row looks slower."""

    def one(side, binary):
        try:
            return speeds(measure(c, replace(env, chisel_rs=binary, side=side, flame=None)))
        except Exception as e:
            return {"error": str(e) or type(e).__name__}

    pairs = [{"head": speeds(result), "base": one("base", env.chisel_base)}]
    if vpn_perf.shortfalls(pairs):
        base = one("base-2", env.chisel_base)
        pairs.append({"head": one("head-2", env.chisel_rs), "base": base})
    return pairs


def run_all(args):
    work = Path(tempfile.mkdtemp(prefix="vpn-bench-"))
    logs = Path(args.logs)
    logs.mkdir(parents=True, exist_ok=True)
    results = {}
    only = set(args.only.split(",")) if args.only else None
    for profile in args.profiles.split(","):
        netem = PROFILES[profile]
        setup_topology(netem)
        procs = Procs(logdir=logs)
        env = Env(
            work, procs, args.chisel_rs, args.chisel_go, f"bench-{os.getpid()}.example.org",
            chisel_classical=args.chisel_classical, chisel_base=args.chisel_base,
            tun_helper=args.tun_helper, profile=profile, wait=args.wait,
            probe=netem.probe_timeout(),
            headscale=args.headscale, tailscale_dir=args.tailscale_dir,
            flame=vpn_flame.Recorder(args.flame) if args.flame else None,
        )
        for ns, argv in peer_spawns(iperf3=bool(shutil.which("iperf3"))):
            procs.spawn(ns, argv, f"{'iperf3' if argv[0] == 'iperf3' else 'peer'}-{ns}")
        wait_listen(NS_SERVER, SERVER_IP, PEER_PORT)
        wait_listen(NS_CLIENT, "127.0.0.1", PEER_PORT)
        env.keep = list(procs.items)
        results[profile] = {}
        for c in contenders():
            if only and c.name not in only:
                continue
            print(f"== {profile}: {c.name}", flush=True)
            missing = [b for b in c.needs if not shutil.which(b)]
            try:
                if missing:
                    raise RuntimeError(f"{', '.join(missing)} not installed")
                results[profile][c.name] = run_contender(c, env, args.duration, args.pings, args.wait)
            except Exception as e:  # one contender failing must not stop the rest
                results[profile][c.name] = {"error": str(e) or type(e).__name__}
                print(f"   failed: {e}", flush=True)
            if env.chisel_base and vpn_perf.gated(profile, c.name):
                measure = lambda c, env: run_contender(c, env, args.duration, args.pings, args.wait)
                results[profile][c.name]["pairs"] = against_base(c, env, results[profile][c.name], measure)
        procs.stop()
        teardown_topology()
    shutil.rmtree(work, ignore_errors=True)
    return results


# ---- the report --------------------------------------------------------------------------

COLUMNS = [
    ("connect ms", "↓ lower", lambda r: r["connect_ms"]),
    ("latency median ms", "↓ lower", lambda r: r["latency"]["median"]),
    ("latency p95 ms", "↓ lower", lambda r: r["latency"]["p95"]),
    ("jitter ms", "↓ lower", lambda r: r["latency"]["jitter"]),
    ("download Mbit/s", "↑ higher", lambda r: r["down_mbit"]),
    ("upload Mbit/s", "↑ higher", lambda r: r["up_mbit"]),
    ("host CPU s", "↓ lower", lambda r: r["cpu_s"]),
    ("tunnel RSS MB", "↓ lower", lambda r: r["rss_mb"]),
]


def cell(value):
    return "n/a" if value is None else f"{value:.1f}"


UDP_COLUMNS = [
    ("download Mbit/s", "↑ higher", lambda r: r["down_mbit"]),
    ("download loss %", "↓ lower", lambda r: r["down_loss_pct"]),
    ("upload Mbit/s", "↑ higher", lambda r: r["up_mbit"]),
    ("upload loss %", "↓ lower", lambda r: r["up_loss_pct"]),
    ("jitter ms", "↓ lower", lambda r: r["jitter_ms"]),
    ("host CPU s", "↓ lower", lambda r: r["cpu_s"]),
    ("tunnel RSS MB", "↓ lower", lambda r: r["rss_mb"]),
]


def render_table(first, columns, rows):
    out = ["| " + first + " | " + " | ".join(c[0] for c in columns) + " |"]
    out.append("|---|" + "---:|" * len(columns))
    out.append("| **Better** | " + " | ".join(c[1] for c in columns) + " |")
    for name, row in rows.items():
        if "error" in row:
            out.append(f"| {name} | failed: {row['error']} |")
        else:
            out.append(f"| {name} | " + " | ".join(cell(c[2](row)) for c in columns) + " |")
    return out + [""]


def render_markdown(results):
    out = []
    for profile, rows in results.items():
        netem = PROFILES.get(profile)
        detail = f" ({' '.join(netem.args())} each way)" if netem and netem.args() else ""
        udp = {n: r for n, r in rows.items() if r.get("udp") or n in UDP_NAMES}
        tcp = {n: r for n, r in rows.items() if n not in udp}
        out += [f"### {profile}{detail}", ""]
        out += render_table("Contender", COLUMNS, tcp)
        if udp:
            offered = UDP_OFFERED_MBIT.get(profile)
            out += [f"UDP, iperf3 at {offered:g} Mbit/s offered each way:", ""]
            out += render_table("UDP contender", UDP_COLUMNS, udp)
        out += render_pq(tcp)
    return "\n".join(out)


def pq_modes(rows):
    """{mode: {"classical", "hybrid", "require-pq"}} for the chisel-rs rows that have the
    three to compare; "hybrid" is the extended tunnel as it negotiates by default."""
    out = {}
    for name in rows:
        if not name.startswith("chisel-rs "):
            continue
        mode, _, variant = name.removeprefix("chisel-rs ").partition(" +")
        if variant in ("classical", "require-pq"):
            ext = f"chisel-rs {mode} +ext"
            hybrid = ext if ext in rows else f"chisel-rs {mode}"
            out.setdefault(mode, {"hybrid": hybrid})[variant] = name
    return out


def render_pq(rows):
    modes = pq_modes(rows)
    if not modes:
        return []
    kinds = ("classical", "hybrid", "require-pq")
    head = "| Mode | " + " | ".join(f"{k} kex | {k} handshake ms | {k} download Mbit/s | {k} upload Mbit/s" for k in kinds) + " |"
    out = ["Post-quantum against classical (handshake: median of fresh client starts; "
           "throughput: steady state):", "", head, "|---|" + "---|---:|---:|---:|" * len(kinds)]
    for mode, names in modes.items():
        cells = []
        for kind in kinds:
            row = rows.get(names.get(kind, ""), {})
            if not row:
                cells += ["n/a"] * 4
            elif "error" in row:
                cells += [f"failed: {row['error']}", "n/a", "n/a", "n/a"]
            else:
                cells += [row.get("kex") or "n/a", cell(row.get("handshake_ms")),
                          cell(row["down_mbit"]), cell(row["up_mbit"])]
        out.append(f"| {mode} | " + " | ".join(cells) + " |")
    return out + [""]


# ---- command line ------------------------------------------------------------------------


def enter_rootless():
    """Re-run this script as root in its own user and network namespace, with /run to itself so
    `ip netns` works."""
    os.execvp("unshare", ["unshare", "-Urnm", sys.executable] + sys.argv + ["--in-userns"])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the contenders over each profile")
    r.add_argument("--chisel-rs", required=True)
    r.add_argument("--chisel-go", default="", help="for the go chisel contenders")
    r.add_argument("--flame", default="", help="write perf flamegraphs of the chisel processes here")
    r.add_argument("--chisel-classical", default="", help="chisel-rs built without ML-KEM")
    r.add_argument("--chisel-base", default="", help="the build the gated rows are compared with")
    r.add_argument("--tun-helper", default="", help="chisel-tun-helper, for the vpn-tun +helper row")
    r.add_argument("--headscale", default="", help="the headscale binary")
    r.add_argument("--tailscale-dir", default="", help="the directory with tailscale and tailscaled")
    r.add_argument("--profiles", default=",".join(PROFILES))
    r.add_argument("--only", default="", help="comma-separated contender names")
    r.add_argument("--duration", type=float, default=5, help="seconds of bulk data each way")
    r.add_argument("--pings", type=int, default=100)
    r.add_argument("--wait", type=float, default=30, help="seconds to wait for a tunnel")
    r.add_argument("--logs", default="vpn-bench-logs")
    r.add_argument("--json", default="vpn-bench.json")
    r.add_argument("--md", default="vpn-bench.md")
    r.add_argument("--in-userns", action="store_true", help=argparse.SUPPRESS)
    pe = sub.add_parser("peer")
    pe.add_argument("--port", type=int, default=PEER_PORT)
    peered = argparse.ArgumentParser(add_help=False)
    peered.add_argument("--target", required=True)
    peered.add_argument("--socks", default="")
    peered.add_argument("--wait", type=float, default=30)
    peered.add_argument("--probe", type=float, default=0.3)
    m = sub.add_parser("measure", parents=[peered])
    m.add_argument("--duration", type=float, default=5)
    m.add_argument("--pings", type=int, default=100)
    h = sub.add_parser("handshake", parents=[peered])
    h.add_argument("--wait-line", default="")
    h.add_argument("argv", nargs=argparse.REMAINDER)
    tx = sub.add_parser("tunexec")
    tx.add_argument("--vnet-hdr", action="store_true", help="open the device with IFF_VNET_HDR")
    tx.add_argument("--helper", default="", help="have chisel-tun-helper on this socket open it")
    tx.add_argument("argv", nargs=argparse.REMAINDER)
    cs = sub.add_parser("classical-source", help="drop ML-KEM from a copy of the tunnel crate")
    cs.add_argument("paths", nargs="+")
    w = sub.add_parser("waitport")
    w.add_argument("host")
    w.add_argument("port", type=int)
    w.add_argument("timeout", type=float)
    d = sub.add_parser("doc", help="splice a results file into docs/bench/vpn-compare.md")
    d.add_argument("--json", required=True)
    d.add_argument("--doc", required=True)
    d.add_argument("--note", default="")
    args = p.parse_args(argv)

    if args.cmd == "peer":
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        serve_peer(args.port, stop)
    elif args.cmd == "waitport":
        return 0 if wait_port(args.host, args.port, args.timeout) else 1
    elif args.cmd == "tunexec":
        exec_with_tun(args.argv[args.argv[:1] == ["--"] :], args.vnet_hdr, args.helper)
    elif args.cmd == "classical-source":
        for path in map(Path, args.paths):
            path.write_text(classical_source(path.read_text(), path.name))
    elif args.cmd in ("measure", "handshake"):
        host, port = args.target.rsplit(":", 1)
        via = ("direct", None)
        if args.socks:
            sh, sp = args.socks.rsplit(":", 1)
            via = ("socks", (sh, int(sp)))
        try:
            if args.cmd == "handshake":
                got = handshake_ms(
                    via, (host, int(port)), args.argv[args.argv[:1] == ["--"] :],
                    wait=args.wait, wait_line=args.wait_line, probe=args.probe,
                )
            else:
                got = measure(via, (host, int(port)), args.duration, args.pings, args.wait, args.probe)
            print(json.dumps(got))
        except NoTunnel as e:
            print(e, file=sys.stderr)
            return 1
    elif args.cmd == "doc":
        results = json.loads(Path(args.json).read_text())
        block = (args.note + "\n\n" if args.note else "") + render_markdown(results)
        path = Path(args.doc)
        path.write_text(splice_text(path.read_text(), START, END, block))
    elif args.cmd == "run":
        if os.geteuid() != 0 and not args.in_userns:
            enter_rootless()
        if args.in_userns:
            subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
            Path("/run/netns").mkdir(exist_ok=True)
        if args.flame and (reason := vpn_flame.unavailable()):
            vpn_flame.note(args.flame, reason)
            print(f"no flamegraphs: {reason}")
            return 0
        results = run_all(args)
        if args.flame:
            vpn_flame.note(args.flame)
        Path(args.json).write_text(json.dumps(results, indent=2))
        md = render_markdown(results)
        Path(args.md).write_text(md)
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
