"""Tests for scripts/vpn_bench.py, the harness that compares chisel with VPNs (bead crs-10g.11).

The network namespaces and the contenders need root and their own binaries, so those run in the
Bench-VPN workflow; what is tested here is what does not: the netem arguments, the measuring
(a real peer and a real SOCKS5 server on loopback), the contenders' command lines and the
report.
"""

import ipaddress
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import vpn_bench as vb
import vpn_tailscale as ts
from workflow_jobs import job, workflow

ROOT = Path(__file__).resolve().parent.parent


class Netem(unittest.TestCase):
    def test_no_impairment_is_no_arguments(self):
        self.assertEqual(vb.Netem().args(), [])

    def test_delay_loss_and_rate_become_tc_arguments(self):
        n = vb.Netem(delay_ms=20, loss_pct=1.5, rate_mbit=100)
        self.assertEqual(n.args(), ["delay", "20ms", "loss", "1.5%", "rate", "100mbit"])

    def test_the_profiles_cover_a_clean_a_slow_and_a_lossy_link(self):
        self.assertEqual(sorted(vb.PROFILES), ["lan", "lossy", "wan"])
        self.assertEqual(vb.PROFILES["lan"].args(), [])
        self.assertGreater(vb.PROFILES["lossy"].loss_pct, 0)
        self.assertGreater(vb.PROFILES["wan"].delay_ms, 0)


class Probe(unittest.TestCase):
    """A SYN into a TUN route is lost until the client holds the device, so a connect is retried
    after a probe timeout, and that timeout is the step every such time is a multiple of (the
    first run's three vpn-tun handshakes were all 306.8 ms, with a 0.3 s timeout)."""

    def test_the_timeout_follows_the_round_trip_of_the_link(self):
        self.assertLess(vb.Netem().probe_timeout(), 0.05)
        self.assertGreater(vb.Netem(delay_ms=20).probe_timeout(), 2 * 0.04)

    def test_the_handshake_probes_with_the_timeout_it_is_given(self):
        seen = []

        class Stop(Exception):
            pass

        def fake(via, target, connect_timeout):
            seen.append(connect_timeout)
            raise Stop

        with mock.patch.object(vb, "ping_open", fake), self.assertRaises(Stop):
            vb.handshake_ms(("direct", None), ("127.0.0.1", 9), ["true"], repeat=1, wait=1, probe=0.07)
        self.assertEqual(seen, [0.07])


class Latency(unittest.TestCase):
    def test_median_p95_and_jitter(self):
        got = vb.summarize_latency([1.0, 2.0, 3.0, 4.0, 5.0])
        self.assertEqual(got["median"], 3.0)
        self.assertEqual(got["p95"], 5.0)
        self.assertAlmostEqual(got["jitter"], 1.0)

    def test_an_empty_run_has_no_numbers(self):
        self.assertEqual(vb.summarize_latency([]), {"median": None, "p95": None, "jitter": None})


def start_peer():
    """A peer on a free loopback port; (port, stop)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    stop = threading.Event()
    threading.Thread(target=vb.serve_peer, args=(port, stop, "127.0.0.1"), daemon=True).start()
    vb.wait_port("127.0.0.1", port, 5)
    return port, stop


def start_socks(upstream_ok=True):
    """A minimal SOCKS5 server (CONNECT, IPv4 address or name) relaying to its target."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def pump(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def serve(c):
        c.recv(3)
        c.sendall(b"\x05\x00")
        head = c.recv(4)
        if head[3] == 1:
            host = socket.inet_ntoa(c.recv(4))
        else:
            host = c.recv(c.recv(1)[0]).decode()
        port = int.from_bytes(c.recv(2), "big")
        up = socket.create_connection((host, port))
        c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        threading.Thread(target=pump, args=(c, up), daemon=True).start()
        pump(up, c)

    def accept():
        while True:
            try:
                c, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener


class Measuring(unittest.TestCase):
    def test_a_direct_measurement_reports_every_metric(self):
        port, stop = start_peer()
        self.addCleanup(stop.set)
        got = vb.measure(("direct", None), ("127.0.0.1", port), duration=0.4, pings=20, wait=5)
        self.assertGreater(got["ready_ts"], 0)
        self.assertGreater(got["down_mbit"], 0)
        self.assertGreater(got["up_mbit"], 0)
        self.assertEqual(len(got["latency_ms"]), 20)

    def test_a_measurement_through_socks5_reaches_the_same_peer(self):
        port, stop = start_peer()
        self.addCleanup(stop.set)
        proxy = start_socks()
        self.addCleanup(proxy.close)
        via = ("socks", ("127.0.0.1", proxy.getsockname()[1]))
        got = vb.measure(via, ("127.0.0.1", port), duration=0.4, pings=10, wait=5)
        self.assertGreater(got["down_mbit"], 0)
        self.assertEqual(len(got["latency_ms"]), 10)

    def test_a_tunnel_that_never_comes_up_is_an_error_after_the_wait(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(vb.NoTunnel):
            vb.measure(("direct", None), ("127.0.0.1", port), duration=0.1, pings=1, wait=0.5)


class Contenders(unittest.TestCase):
    def test_there_is_one_per_mode_the_issue_names(self):
        names = [c.name for c in vb.contenders()]
        for want in (
            "chisel-rs ws", "chisel-rs socks", "chisel-rs vpn-socks", "go chisel ws",
            "go chisel socks", "wireguard (kernel)", "openvpn udp", "openvpn tcp", "ssh socks",
        ):
            self.assertIn(want, names)
        self.assertEqual(len(names), len(set(names)))

    def test_chisel_commands_follow_the_cli(self):
        server, client = vb.chisel_commands("chisel", "ws", "10.99.0.1", "bench.example.org")
        self.assertEqual(server, ["chisel", "server", "--port", "8080"])
        self.assertEqual(
            client, ["chisel", "client", "http://10.99.0.1:8080", "127.0.0.1:7001:10.99.0.1:7000"]
        )
        server, client = vb.chisel_commands("chisel", "socks", "10.99.0.1", "bench.example.org")
        self.assertIn("--socks5", server)
        self.assertEqual(client[-1], "127.0.0.1:1080:socks")

    def test_the_vpn_commands_take_the_extension_domain_and_key_at_run_time(self):
        server, client = vb.chisel_commands(
            "chisel", "vpn-socks", "10.99.0.1", "bench.example.org",
            identities="/x/ids.json", identity="/x/key",
        )
        for flag in ("--extended", "--vpn"):
            self.assertIn(flag, server)
        self.assertEqual(server[server.index("--identities") + 1], "/x/ids.json")
        self.assertEqual(server[server.index("--extension-domain") + 1], "bench.example.org")
        self.assertEqual(client[client.index("--identity") + 1], "/x/key")
        self.assertIn("--vpn-socks", client)

    def test_the_identities_file_lets_the_client_reach_only_the_peer(self):
        ids = vb.identities_json("ssh-ed25519 AAAA key", "10.99.0.1")
        self.assertEqual(ids["bench"]["keys"], ["ssh-ed25519 AAAA key"])
        self.assertEqual(ids["bench"]["vpn"]["allow"], ["10.99.0.1/32"])


class ChiselModes(unittest.TestCase):
    """crs-t1s2: QUIC, the real TUN mode, and post-quantum against classical."""

    def test_every_mode_has_its_require_pq_and_classical_variant(self):
        names = [c.name for c in vb.contenders()]
        for base in ("ws", "socks", "vpn-socks", "quic ws", "quic socks", "vpn-tun"):
            for variant in ("", " +require-pq", " +classical"):
                self.assertIn(f"chisel-rs {base}{variant}", names)
        # require-pq needs --extended, so the plain modes also get an extended baseline.
        self.assertIn("chisel-rs ws +ext", names)
        self.assertIn("chisel-rs socks +ext", names)
        self.assertEqual(len(names), len(set(names)))

    def commands(self, kind, variant=""):
        return vb.chisel_commands(
            "chisel", kind, "10.99.0.1", "bench.example.org",
            identities="/x/ids.json", identity="/x/key", variant=variant,
        )

    def test_quic_is_asked_for_on_both_sides_of_an_extended_tunnel(self):
        for kind in ("quic-ws", "quic-socks"):
            server, client = self.commands(kind)
            for argv in (server, client):
                self.assertIn("--extended", argv)
                self.assertIn("--quic", argv)
                self.assertEqual(argv[argv.index("--extension-domain") + 1], "bench.example.org")
        self.assertIn("--socks5", self.commands("quic-socks")[0])

    def test_require_pq_goes_to_both_sides_and_ext_alone_does_not(self):
        server, client = self.commands("ws", "require-pq")
        for argv in (server, client):
            self.assertIn("--require-pq", argv)
            self.assertIn("--extended", argv)
        for variant in ("ext", "classical"):
            server, client = self.commands("ws", variant)
            self.assertIn("--extended", client)
            self.assertNotIn("--require-pq", server + client)

    def test_the_server_pool_holds_the_address_the_tun_client_is_given(self):
        # The first run's three vpn-tun rows failed: "vpn address4 100.64.0.2 is outside the
        # pool 100.92.0.0/16" (the pool defaults to a /16 drawn from the server's key).
        server, _ = self.commands("vpn-tun")
        pool = ipaddress.ip_network(server[server.index("--vpn-pool") + 1])
        self.assertIn(ipaddress.ip_address(vb.TUN_ADDR), pool)

    def test_the_plain_tunnels_stay_as_they_were(self):
        self.assertNotIn("--extended", self.commands("ws")[0] + self.commands("ws")[1])

    def test_the_tun_client_takes_the_descriptor_the_launcher_leaves_open(self):
        server, client = self.commands("vpn-tun")
        self.assertIn("--vpn", server)
        self.assertEqual(client[client.index("--vpn-tun-fd") + 1], str(vb.TUN_FD))
        self.assertNotIn("--vpn-socks", client)

    def test_the_l3_contender_gives_both_ends_a_tun_and_quic(self):
        # Decision 0019 §10, slice L3: packets in QUIC datagrams, a TUN at each end. strict,
        # so a run that fell back to the stream mode is an error rather than an L3 number.
        server, client = self.commands("vpn-l3")
        for argv in (server, client):
            self.assertIn("--quic", argv)
            self.assertIn("--extended", argv)
            self.assertEqual(argv[argv.index("--vpn-tun-fd") + 1], str(vb.TUN_FD))
        self.assertIn("--vpn-l3", server)
        self.assertEqual(client[client.index("--vpn-l3") + 1], "strict")
        pool = ipaddress.ip_network(server[server.index("--vpn-pool") + 1])
        self.assertIn(ipaddress.ip_address(vb.TUN_ADDR6), pool)
        names = [c.name for c in vb.contenders()]
        self.assertIn("chisel-rs vpn-l3", names)
        self.assertIn("chisel-rs vpn-l3 +offload", names)
        vpn = vb.identities_json("key", vb.VPN_PEER6, address6=vb.TUN_ADDR6)["bench"]["vpn"]
        self.assertEqual(vpn, {"allow": [f"{vb.VPN_PEER6}/128"], "address6": vb.TUN_ADDR6, "l3": True})

    def test_the_peer_answers_over_ipv6_too(self):
        stop = threading.Event()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        threading.Thread(target=vb.serve_peer, args=(port, stop), daemon=True).start()
        self.addCleanup(stop.set)
        self.assertTrue(vb.wait_port("::1", port, 5))

    def test_the_tun_mode_has_an_offloaded_variant(self):
        # crs-obsp: the launcher opens the device with IFF_VNET_HDR, which is how the client
        # is asked for offloaded frames; the plain row stays as it was, to compare with.
        names = [c.name for c in vb.contenders()]
        self.assertIn("chisel-rs vpn-tun +offload", names)
        plain = vb.tunexec_argv(["chisel", "client"], offload=False)
        self.assertNotIn("--vnet-hdr", plain)
        offloaded = vb.tunexec_argv(["chisel", "client"], offload=True)
        self.assertEqual(offloaded[offloaded.index("tunexec") + 1], "--vnet-hdr")
        self.assertEqual(offloaded[-2:], ["chisel", "client"])
        # The offload is no other change to the command line.
        server, client = self.commands("vpn-tun", "offload")
        self.assertEqual((server, client), self.commands("vpn-tun"))

    def test_the_tun_variants_say_how_the_device_is_opened_and_its_mtu(self):
        # crs-obsp: offloaded frames at the usual MTU, and with a jumbo MTU, each against the
        # plain device.
        self.assertEqual(vb.tun_options(""), (False, 1400))
        self.assertEqual(vb.tun_options("offload"), (True, 1400))
        self.assertEqual(vb.tun_options("jumbo"), (True, 9000))
        names = [c.name for c in vb.contenders()]
        self.assertIn("chisel-rs vpn-tun +jumbo", names)

    def test_the_tun_mode_has_a_helper_owned_offloaded_variant(self):
        # crs-6jii: chisel-tun-helper opens the device with IFF_VNET_HDR, to compare with the
        # launcher's +offload row; nothing else about the row changes.
        names = [c.name for c in vb.contenders()]
        self.assertIn("chisel-rs vpn-tun +helper", names)
        self.assertEqual(vb.tun_options("helper"), (True, 1400))
        self.assertEqual(self.commands("vpn-tun", "helper"), self.commands("vpn-tun"))
        argv = vb.tunexec_argv(["chisel", "client"], offload=True, helper="/w/helper.sock")
        self.assertEqual(argv[argv.index("--helper") + 1], "/w/helper.sock")
        self.assertIn("--vnet-hdr", argv)
        self.assertEqual(argv[-2:], ["chisel", "client"])
        self.assertNotIn("--helper", vb.tunexec_argv(["chisel", "client"], offload=True))

    def test_the_helper_serves_only_the_bench_and_only_its_device(self):
        argv = vb.helper_argv("/b/chisel-tun-helper", "/w/helper.sock")
        self.assertEqual(argv[0], "/b/chisel-tun-helper")
        self.assertEqual(argv[argv.index("--socket") + 1], "/w/helper.sock")
        self.assertEqual(argv[argv.index("--tun-prefix") + 1], vb.TUN_DEV)
        self.assertEqual(argv[argv.index("--allow-uid") + 1], str(vb.os.getuid()))

    def test_the_launcher_asks_the_helper_for_an_offloaded_device(self):
        lines, sock = self.fake_helper({
            "hello 2": ("ok 2 vnet-hdr", False),
            f"open-tun {vb.TUN_DEV} 1400 vnet-hdr": ("ok vnet-hdr", True),
        })
        fd = vb.helper_open_tun(sock, vb.TUN_DEV, 1400)
        self.assertGreaterEqual(fd, 0)
        vb.os.close(fd)
        self.assertEqual(lines, ["hello 2", f"open-tun {vb.TUN_DEV} 1400 vnet-hdr"])

    def test_an_older_helper_is_named_and_not_asked_to_open(self):
        lines, sock = self.fake_helper({"hello 2": ("err unknown command", False)})
        with self.assertRaisesRegex(RuntimeError, "upgrade chisel-tun-helper"):
            vb.helper_open_tun(sock, vb.TUN_DEV, 1400)
        self.assertEqual(lines, ["hello 2"])

    def test_a_plain_descriptor_from_the_helper_is_refused(self):
        lines, sock = self.fake_helper({
            "hello 2": ("ok 2 vnet-hdr", False),
            f"open-tun {vb.TUN_DEV} 1400 vnet-hdr": ("ok", True),
        })
        with self.assertRaisesRegex(RuntimeError, "frame mode"):
            vb.helper_open_tun(sock, vb.TUN_DEV, 1400)

    def fake_helper(self, answers):
        """A helper on a socketpair answering each line from `answers` (reply, with an fd)."""
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(ours.close)
        lines = []

        def serve():
            with theirs, theirs.makefile("rb") as f:
                for raw in f:
                    line = raw.decode().rstrip("\n")
                    lines.append(line)
                    reply, with_fd = answers.get(line, ("err unexpected", False))
                    data = (reply + "\n").encode()
                    if with_fd:
                        a, b = socket.socketpair()
                        socket.send_fds(theirs, [data], [a.fileno()])
                        a.close(), b.close()
                    else:
                        theirs.sendall(data)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        return lines, ours

    def test_the_tun_identity_fixes_the_address_the_device_gets(self):
        ids = vb.identities_json("ssh-ed25519 AAAA key", "10.98.0.1", address4="100.64.0.2")
        self.assertEqual(ids["bench"]["vpn"]["address4"], "100.64.0.2")


class ClassicalBuild(unittest.TestCase):
    """chisel-rs prefers ML-KEM already, so a classical baseline is a build without it, made
    from the real sources in CI only."""

    def patched(self, name):
        return vb.classical_source((ROOT / "crates" / "tunnel" / "src" / name).read_text(), name)

    def test_the_ssh_default_preference_loses_the_hybrid_exchange(self):
        out = self.patched("ssh.rs")
        body = out[out.index("pub fn preferred() -> Preferred") :]
        body = body[: body.index("\n}\n")]
        self.assertIn("CURVE25519", body)
        self.assertNotIn("MLKEM", body)

    def test_the_quic_tls_provider_is_pinned_to_x25519(self):
        self.assertIn("kx_group::X25519]", self.patched("quic.rs"))

    def test_a_source_that_moved_fails_the_build_instead_of_measuring_pq_twice(self):
        for name in ("ssh.rs", "quic.rs"):
            with self.assertRaises(ValueError):
                vb.classical_source("fn other() {}", name)


class ClientLog(unittest.TestCase):
    def test_the_negotiated_key_exchange_is_read_from_the_client_log(self):
        log = "2026 client: Connected\n2026 client: SSH key exchange: mlkem768x25519-sha256\n"
        self.assertEqual(vb.kex_from_log(log), "mlkem768x25519-sha256")
        self.assertIsNone(vb.kex_from_log("client: Connected"))

    def test_quic_that_fell_back_is_not_a_quic_measurement(self):
        self.assertTrue(vb.quic_state("client: QUIC data path: connected to 10.99.0.1:8080"))
        self.assertIsNone(vb.quic_state("client: Connected"))
        with self.assertRaises(RuntimeError):
            vb.quic_state("client: QUIC unavailable (timeout): using the websocket path")


class Handshake(unittest.TestCase):
    def test_it_is_the_median_of_fresh_client_starts(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        script = (
            "import sys,threading; sys.path.insert(0, sys.argv[1]); import vpn_bench as vb;"
            "vb.serve_peer(int(sys.argv[2]), threading.Event(), '127.0.0.1')"
        )
        got = vb.handshake_ms(
            ("direct", None), ("127.0.0.1", port),
            [sys.executable, "-c", script, str(ROOT / "scripts"), str(port)], repeat=3, wait=10,
        )
        self.assertEqual(len(got["samples"]), 3)
        self.assertEqual(got["median"], sorted(got["samples"])[1])


class Tailscale(unittest.TestCase):
    """crs-t1s2: tailscaled joined to a headscale in the harness; nothing leaves the runner."""

    def test_the_contenders_cover_both_modes_and_both_paths(self):
        names = [c.name for c in vb.contenders()]
        for mode in ("userspace", "kernel"):
            self.assertIn(f"tailscale {mode}", names)
            self.assertIn(f"tailscale {mode} derp", names)

    def test_headscale_uses_only_its_own_relay_and_phones_nobody(self):
        cfg = ts.headscale_config(Path("/w"), "10.99.0.1")
        self.assertIn("server_url: https://10.99.0.1:8443", cfg)
        self.assertIn("urls: []", cfg)
        self.assertIn("auto_update_enabled: false", cfg)
        self.assertIn("disable_check_updates: true", cfg)
        self.assertRegex(cfg, r"logtail:\n  enabled: false")
        self.assertRegex(cfg, r"magic_dns: false\n.*\n  override_local_dns: false")
        self.assertIn("automatically_add_embedded_derp_region: true", cfg)
        for outside in ("tailscale.com", "1.1.1.1", "letsencrypt"):
            self.assertNotIn(outside, cfg)

    def test_tailscaled_logs_nowhere_and_picks_its_mode(self):
        argv = ts.tailscaled_argv("/bin/tailscaled", Path("/w/c"), "userspace", "/w/ca.pem", socks=1055)
        self.assertIn("TS_NO_LOGS_NO_SUPPORT=true", argv)
        self.assertIn("SSL_CERT_FILE=/w/ca.pem", argv)
        self.assertIn("--no-logs-no-support", argv)
        self.assertIn("--tun=userspace-networking", argv)
        self.assertIn("--socks5-server=127.0.0.1:1055", argv)
        kernel = ts.tailscaled_argv("/bin/tailscaled", Path("/w/c"), "kernel", "/w/ca.pem")
        self.assertNotIn("--tun=userspace-networking", kernel)
        self.assertTrue(any(a.startswith("--tun=ts") for a in kernel))

    def test_joining_needs_no_account_only_the_harness_key(self):
        argv = ts.up_argv("/bin/tailscale", "/w/c.sock", "10.99.0.1", "KEY", "client")
        self.assertIn("--login-server=https://10.99.0.1:8443", argv)
        self.assertIn("--authkey=KEY", argv)
        self.assertIn("--accept-dns=false", argv)

    def test_waiting_for_the_first_answer_sends_one_ping_at_a_time(self):
        # `ping --c=100 --until-direct=false` sends all 100, a second apart, and would count
        # that time as connecting.
        argv = ts.ping_argv("/bin/tailscale", "/w/c.sock", "100.64.0.1", direct=False)
        self.assertIn("--c=1", argv)
        self.assertIn("--until-direct=false", argv)

    def test_waiting_for_a_direct_path_pings_until_there_is_one(self):
        argv = ts.ping_argv("/bin/tailscale", "/w/c.sock", "100.64.0.1", direct=True)
        self.assertIn("--until-direct=true", argv)
        self.assertEqual(argv[-1], "100.64.0.1")

    def test_the_path_a_measurement_took_is_read_from_the_status(self):
        def status(**peer):
            return json.dumps({"Peer": {"k": peer}})

        self.assertEqual(ts.peer_path(status(CurAddr="10.99.0.1:41641", Relay="headscale")), "direct")
        self.assertEqual(ts.peer_path(status(CurAddr="", Relay="headscale")), "derp")
        self.assertIsNone(ts.peer_path(status(CurAddr="", Relay="")))


class WireGuard(unittest.TestCase):
    def wg_set_calls(self):
        """The `wg set` argument lists start_wireguard runs, with `run` recorded, not executed."""
        calls = []
        self.inputs = {}

        def fake_run(*argv, **kw):
            calls.append(list(argv))
            self.inputs[tuple(argv)] = kw.get("input")
            return SimpleNamespace(stdout="key\n", stderr="", returncode=0)

        with tempfile.TemporaryDirectory() as work, mock.patch.object(vb, "run", fake_run):
            vb.start_wireguard(SimpleNamespace(work=Path(work)))
        return [c for c in calls if c[:3] == ["ip", "netns", "exec"] and c[4:6] == ["wg", "set"]]

    def test_the_interface_options_come_before_the_peer(self):
        # `wg set` takes the interface's own options (listen-port, private-key) first; after
        # `peer KEY` every word is a peer option, and listen-port there is an error (crs-ysxe:
        # the first Bench-VPN run failed every wireguard row on it).
        calls = self.wg_set_calls()
        self.assertEqual(len(calls), 2)
        for argv in calls:
            peer = argv.index("peer")
            for option in ("private-key", "listen-port"):
                if option in argv:
                    self.assertLess(argv.index(option), peer, argv)

    def test_the_private_key_goes_in_on_stdin_not_by_path(self):
        # The second Bench-VPN run got `fopen: Permission denied` from wg on the key file in
        # the work directory (crs-ysxe); standard input has no path to be refused.
        for argv in self.wg_set_calls():
            self.assertEqual(argv[argv.index("private-key") + 1], "/dev/stdin", argv)
            self.assertEqual(self.inputs[tuple(argv)], "key\n")


class Commands(unittest.TestCase):
    def test_a_failed_command_says_why_in_the_error_that_reaches_the_report(self):
        # The wireguard rows said "returned non-zero exit status 1" and nothing else.
        with self.assertRaises(Exception) as caught:
            vb.run("sh", "-c", "echo bad-$((6 * 7)) >&2; exit 3")  # the argv never spells it
        self.assertIn("bad-42", str(caught.exception))


class Report(unittest.TestCase):
    RESULTS = {
        "lan": {
            "chisel-rs ws": {
                "connect_ms": 12.5, "latency": {"median": 0.4, "p95": 0.6, "jitter": 0.1},
                "down_mbit": 900.0, "up_mbit": 850.0, "cpu_s": 2.0, "rss_mb": 18.0,
            },
            "openvpn tcp": {"error": "tunnel did not come up"},
        },
    }

    def test_a_table_per_profile_with_the_better_direction(self):
        md = vb.render_markdown(self.RESULTS)
        self.assertIn("### lan", md)
        self.assertIn("↑ higher", md)
        self.assertIn("↓ lower", md)
        self.assertIn("| chisel-rs ws | 12.5 |", md)
        self.assertIn("900", md)

    def test_a_contender_that_failed_says_why_instead_of_a_row_of_numbers(self):
        md = vb.render_markdown(self.RESULTS)
        self.assertIn("| openvpn tcp | failed: tunnel did not come up |", md)

    def test_post_quantum_rows_are_compared_in_a_table_of_their_own(self):
        row = {
            "connect_ms": 60.0, "latency": {"median": 0.4, "p95": 0.6, "jitter": 0.1},
            "down_mbit": 900.0, "up_mbit": 850.0, "cpu_s": 2.0, "rss_mb": 18.0,
        }
        results = {"lan": {
            "chisel-rs ws +classical": {**row, "handshake_ms": 3.5, "kex": "curve25519-sha256"},
            "chisel-rs ws +ext": {**row, "handshake_ms": 3.75, "kex": "mlkem768x25519-sha256"},
            "chisel-rs ws +require-pq": {**row, "handshake_ms": 3.8, "kex": "mlkem768x25519-sha256"},
        }}
        md = vb.render_markdown(results)
        self.assertIn("Post-quantum against classical", md)
        self.assertRegex(md, r"\| ws \| curve25519-sha256 \| 3\.5 \|.*mlkem768x25519-sha256 \| 3\.8")

    def test_the_block_is_spliced_between_the_markers_of_the_doc(self):
        doc = (ROOT / "docs" / "bench" / "vpn-compare.md").read_text()
        self.assertIn(vb.START, doc)
        self.assertIn(vb.END, doc)
        out = vb.splice_text(doc, vb.START, vb.END, "BLOCK")
        self.assertIn(vb.START + "\nBLOCK\n" + vb.END, out)


class Workflow(unittest.TestCase):
    ALL = workflow("nightly.yml")
    TEXT = job(ALL, "vpn-bench")

    def test_it_runs_by_hand_and_weekly_and_never_on_pull_requests(self):
        head = self.ALL.split("jobs:")[0]
        self.assertIn("workflow_dispatch:", head)
        self.assertIn("schedule:", head)
        self.assertNotIn("pull_request", head)
        self.assertNotIn("push:", head)

    def test_it_builds_the_ref_asked_for_and_a_classical_twin(self):
        self.assertIn("ref: ${{ inputs.build_ref || github.sha }}", self.TEXT)
        self.assertIn("--features vpn", self.TEXT)
        self.assertIn("classical-source", self.TEXT)
        self.assertIn("--chisel-classical", self.TEXT)

    def test_it_builds_the_tun_helper_for_the_helper_row(self):
        # crs-6jii: the "+helper" row needs chisel-tun-helper beside chisel.
        self.assertIn("cargo build --release -p chisel-rs-tun-helper", self.TEXT)
        self.assertIn('--tun-helper "$RUNNER_TEMP/chisel-tun-helper"', self.TEXT)

    def test_tailscale_and_headscale_are_pinned_and_checked_before_use(self):
        self.assertRegex(self.TEXT, r"TAILSCALE_VERSION: \d+\.\d+\.\d+")
        self.assertRegex(self.TEXT, r"HEADSCALE_VERSION: \d+\.\d+\.\d+")
        self.assertRegex(self.TEXT, r"TAILSCALE_SHA256: [0-9a-f]{64}")
        self.assertRegex(self.TEXT, r"HEADSCALE_SHA256: [0-9a-f]{64}")
        self.assertEqual(self.TEXT.count("sha256sum -c"), 2)
        self.assertIn("--headscale", self.TEXT)
        self.assertIn("--tailscale-dir", self.TEXT)

    def test_it_installs_a_pinned_boringtun_from_its_lockfile(self):
        install = self.TEXT.split("Install the contenders")[1].split("- name:")[0]
        self.assertRegex(install, r"cargo install --locked boringtun-cli --version \d+\.\d+\.\d+")

    def test_it_installs_iperf3_for_the_udp_rows(self):
        install = self.TEXT.split("Install the contenders")[1].split("- name:")[0]
        self.assertIn("iperf3", install)

    def test_it_runs_as_root_on_a_hosted_runner_and_keeps_the_results(self):
        self.assertIn("runs-on: ubuntu-24.04", self.TEXT)
        self.assertIn("sudo", self.TEXT)
        self.assertIn("scripts/vpn_bench.py", self.TEXT)
        self.assertIn("upload-artifact", self.TEXT)
        self.assertIn("GITHUB_STEP_SUMMARY", self.TEXT)

    def test_it_measures_the_l3_mode_and_profiles_it(self):
        compare = self.TEXT.split("Run the comparison")[1].split("Install perf")[0]
        self.assertNotIn("--only", compare)  # every contender, the l3 ones among them
        flame = self.TEXT.split("Flamegraphs of the chisel client and server")[1]
        self.assertIn("chisel-rs vpn-l3", flame.split("upload-artifact")[0])


class Docs(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def test_the_contender_table_and_the_results_page_say_what_the_l3_row_is(self):
        self.assertIn("\n| chisel-rs vpn-l3 |", (self.ROOT / "docs" / "vpn-bench.md").read_text())
        results = (self.ROOT / "docs" / "bench" / "vpn-compare.md").read_text()
        self.assertIn("**`vpn-l3`", results.split(vb.START)[0])



class LinkTypes(unittest.TestCase):
    """crs-y8to: every kind of chisel link has a row: reverse remotes, TLS, as well as the
    forwarded port and SOCKS remote."""

    def commands(self, kind, binary="chisel", **kw):
        return vb.chisel_commands(binary, kind, "10.99.0.1", "bench.example.org", **kw)

    def test_the_reverse_and_tls_links_have_rows_for_both_chisels(self):
        names = [c.name for c in vb.contenders()]
        for want in (
            "chisel-rs reverse ws", "chisel-rs reverse socks", "chisel-rs wss",
            "go chisel reverse ws", "go chisel wss",
        ):
            self.assertIn(want, names)
        self.assertEqual(len(names), len(set(names)))

    def test_a_reverse_forward_listens_on_the_server_and_dials_from_the_client(self):
        server, client = self.commands("reverse-ws")
        self.assertIn("--reverse", server)
        self.assertEqual(
            client[-2:], ["http://10.99.0.1:8080", f"R:127.0.0.1:{vb.REVERSE_PORT}:127.0.0.1:7000"]
        )

    def test_a_reverse_socks_remote_serves_socks_from_the_client(self):
        server, client = self.commands("reverse-socks")
        self.assertIn("--reverse", server)
        self.assertNotIn("--socks5", server)
        self.assertEqual(client[-1], f"R:127.0.0.1:{vb.REVERSE_SOCKS_PORT}:socks")

    def test_a_tls_link_serves_https_and_the_client_trusts_only_its_certificate(self):
        server, client = self.commands("wss", tls=("/x/tls.key", "/x/tls.crt"))
        self.assertEqual(server[server.index("--tls-key") + 1], "/x/tls.key")
        self.assertEqual(server[server.index("--tls-cert") + 1], "/x/tls.crt")
        self.assertEqual(client[client.index("--tls-ca") + 1], "/x/tls.crt")
        self.assertIn("https://10.99.0.1:8080", client)
        self.assertEqual(client[-1], "127.0.0.1:7001:10.99.0.1:7000")
        with self.assertRaises(ValueError):
            self.commands("wss")

    def test_a_reverse_link_is_measured_from_the_server_side(self):
        # The reverse listener is on the server, and the peer it reaches beside the client, so
        # the link is crossed once, as for the forward rows.
        self.assertEqual(vb.MEASURED_FROM.get("reverse-ws"), vb.NS_SERVER)
        self.assertEqual(vb.MEASURED_FROM.get("reverse-socks"), vb.NS_SERVER)
        self.assertNotIn("ws", vb.MEASURED_FROM)
        tunnel = vb.Tunnel(("direct", None), ("127.0.0.1", 7002), 0.0, ns=vb.NS_SERVER)
        seen = []

        def fake(*argv, **kw):
            seen.append(argv)
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")

        with mock.patch.object(vb, "run", fake):
            vb.in_ns(tunnel, "measure", [], "failed")
        self.assertEqual(seen[0][:5], ("ip", "netns", "exec", vb.NS_SERVER, sys.executable))

    def test_each_side_has_a_peer(self):
        spawned = [ns for ns, _ in vb.peer_spawns()]
        self.assertEqual(sorted(spawned), sorted([vb.NS_SERVER, vb.NS_CLIENT]))



def iperf3_report(bits, lost_percent, jitter_ms, received_bits=None):
    """An iperf3 -u -J report: `end.sum` as every version writes it, and `end.sum_received`
    as newer ones add."""
    end = {"sum": {"bits_per_second": bits, "lost_percent": lost_percent, "jitter_ms": jitter_ms}}
    if received_bits is not None:
        end["sum_received"] = {"bits_per_second": received_bits}
    return json.dumps({"start": {}, "intervals": [], "end": end})


class Udp(unittest.TestCase):
    """crs-y8to: UDP links (chisel's /udp remotes, over SSH and QUIC) measured with a paced
    offered load, beside the carriers that take UDP natively, in a table of their own."""

    UDP_ROWS = (
        "chisel-rs udp", "chisel-rs quic udp", "go chisel udp", "chisel-rs vpn-tun udp",
        "chisel-rs vpn-l3 udp", "wireguard (kernel) udp", "tailscale kernel udp",
    )

    def test_the_udp_rows_exist_and_are_measured_as_udp(self):
        by_name = {c.name: c for c in vb.contenders()}
        for name in self.UDP_ROWS:
            self.assertEqual(by_name[name].measure, "udp", name)
            self.assertIn("iperf3", by_name[name].needs, name)
        self.assertEqual(by_name["chisel-rs ws"].measure, "tcp")

    def test_a_udp_remote_forwards_iperf3s_control_and_its_datagrams(self):
        for kind in ("udp", "quic-udp"):
            server, client = vb.chisel_commands("chisel", kind, "10.99.0.1", "bench.example.org")
            port = vb.IPERF_PORT
            self.assertEqual(
                client[-2:],
                [f"127.0.0.1:{port}:10.99.0.1:{port}", f"127.0.0.1:{port}:10.99.0.1:{port}/udp"],
            )
            self.assertEqual("--quic" in server and "--quic" in client, kind == "quic-udp")

    def test_the_offered_load_is_the_link_rate_or_a_high_fixed_one(self):
        self.assertEqual(vb.UDP_OFFERED_MBIT, {"lan": 2000, "wan": 100, "lossy": 100})
        self.assertEqual(set(vb.UDP_OFFERED_MBIT), set(vb.PROFILES))

    def test_iperf3_is_paced_and_sized_to_fit_every_tunnel(self):
        argv = vb.iperf3_argv("10.98.0.1", 100, 5, reverse=False)
        self.assertEqual(
            argv,
            ["iperf3", "-c", "10.98.0.1", "-p", str(vb.IPERF_PORT), "-u", "-b", "100M", "-t", "5",
             "-l", "1200", "-J"],
        )
        self.assertEqual(vb.iperf3_argv("fd98::1", 2000, 5, reverse=True)[-1], "-R")

    def test_the_delivered_rate_and_the_loss_are_read_from_its_report(self):
        got = vb.parse_iperf3(iperf3_report(100e6, 10.0, 0.5, received_bits=90e6))
        self.assertEqual(got, {"mbit": 90.0, "loss_pct": 10.0, "jitter_ms": 0.5})
        # An older iperf3 gives the sender's rate only: delivered is that less what was lost.
        got = vb.parse_iperf3(iperf3_report(100e6, 25.0, 1.0))
        self.assertEqual(got, {"mbit": 75.0, "loss_pct": 25.0, "jitter_ms": 1.0})

    def test_an_iperf3_error_is_the_rows_error(self):
        with self.assertRaisesRegex(RuntimeError, "unable to connect"):
            vb.parse_iperf3(json.dumps({"error": "unable to connect to server"}))

    def test_the_udp_rows_have_their_own_table_and_say_what_was_offered(self):
        tcp = {"connect_ms": 1, "latency": {"median": 1, "p95": 1, "jitter": 0}, "down_mbit": 1,
               "up_mbit": 1, "cpu_s": 1, "rss_mb": 1}
        udp = {"udp": True, "offered_mbit": 100, "down_mbit": 90.0, "down_loss_pct": 10.0,
               "up_mbit": 80.0, "up_loss_pct": 20.0, "jitter_ms": 0.5, "cpu_s": 2.0, "rss_mb": 3.0}
        md = vb.render_markdown({"wan": {"chisel-rs ws": tcp, "chisel-rs udp": udp}})
        tcp_table, udp_table = md.split("| UDP contender |")
        self.assertIn("| chisel-rs ws |", tcp_table)
        self.assertNotIn("chisel-rs udp", tcp_table)
        self.assertIn("| chisel-rs udp | 90.0 | 10.0 | 80.0 | 20.0 | 0.5 | 2.0 | 3.0 |", udp_table)
        self.assertIn("100 Mbit/s offered", md)
        self.assertIn("download loss %", udp_table.splitlines()[0])

    def test_iperf3s_server_runs_behind_the_server(self):
        self.assertIn((vb.NS_SERVER, ["iperf3", "-s", "-p", str(vb.IPERF_PORT)]),
                      vb.peer_spawns(iperf3=True))
        self.assertNotIn("iperf3", str(vb.peer_spawns()))



class OtherModels(unittest.TestCase):
    """crs-y8to: the reverse VPN (an offered network reached through the hub), WireGuard in
    userspace, IPsec and ssh -w."""

    def test_the_rows_exist(self):
        names = [c.name for c in vb.contenders()]
        for want in (
            "chisel-rs vpn-offer", "wireguard (boringtun userspace)",
            "ipsec esp (static keys)", "ssh tun",
        ):
            self.assertIn(want, names)
        self.assertEqual(len(names), len(set(names)))
        # --only takes a comma-separated list of names.
        self.assertFalse([n for n in names if "," in n])

    def test_the_offerer_offers_the_peer_and_the_consumer_reaches_it_through_the_hub(self):
        ids = vb.offer_identities("ssh-ed25519 LAB", "ssh-ed25519 ME", vb.VPN_PEER_IP)
        self.assertEqual(ids["lab"]["vpn"]["offer"], [{"to": f"{vb.VPN_PEER_IP}/32"}])
        self.assertEqual(
            ids["bench"]["vpn"]["reach"], [{"from": "lab", "to": f"{vb.VPN_PEER_IP}/32"}]
        )
        server, offerer, consumer = vb.offer_commands(
            "chisel", "10.99.0.1", "bench.example.org", "/x/ids.json", "/x/lab", "/x/me"
        )
        for flag in ("--vpn", "--vpn-offer", "--extended"):
            self.assertIn(flag, server)
        self.assertEqual(offerer[offerer.index("--vpn-offer") + 1], f"{vb.VPN_PEER_IP}/32")
        self.assertEqual(offerer[offerer.index("--identity") + 1], "/x/lab")
        self.assertEqual(consumer[consumer.index("--identity") + 1], "/x/me")
        self.assertIn("--vpn-socks", consumer)
        self.assertNotIn("--vpn-offer", consumer)

    def test_boringtun_runs_in_the_foreground_as_root(self):
        self.assertEqual(
            vb.boringtun_argv("wgbc"),
            ["boringtun-cli", "--foreground", "--disable-drop-privileges", "wgbc"],
        )

    def test_ipsec_is_esp_in_tunnel_mode_with_aes_gcm_both_ways(self):
        cmds = vb.ipsec_commands("10.99.0.2", "10.99.0.1", "10.103.0.2", "10.103.0.1", "ab" * 20)
        text = [" ".join(c) for c in cmds]
        states = [t for t in text if " xfrm state add " in f" {t} "]
        policies = [t for t in text if " xfrm policy add " in f" {t} "]
        self.assertEqual(len(states), 2)
        self.assertEqual({p.split(" dir ")[1].split()[0] for p in policies}, {"out", "in"})
        for state in states:
            self.assertIn("proto esp", state)
            self.assertIn("mode tunnel", state)
            self.assertIn("rfc4106(gcm(aes))", state)

    def test_ssh_tun_asks_for_a_point_to_point_tunnel_the_server_allows(self):
        self.assertIn("PermitTunnel=point-to-point", " ".join(vb.sshd_argv("/x/host", "/x/keys")))
        client = vb.ssh_tun_argv("/x/key", "me")
        self.assertEqual(client[client.index("-w") + 1], "0:0")
        self.assertIn("Tunnel=point-to-point", client)


if __name__ == "__main__":
    unittest.main()
