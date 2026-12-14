"""Guard: the privileged TUN helper's install files and its CI (crs-10g.5, decision 0007 §8).

The helper (crates/tun-helper) is the one piece that needs CAP_NET_ADMIN, so what it is allowed
to be is pinned here:

- the systemd unit grants that one capability and nothing else, runs as an unprivileged user,
  and lets the service reach only /dev/net/tun and the Unix and netlink address families;
- docs/vpn-helper.md documents the install, the allowed users and the uid check;
- CI runs the real-TUN test under sudo in rust.yml, whose TUN helper gate always reports, as the others do (crs-rgax).
"""

import re
import unittest
from pathlib import Path

from workflow_jobs import WORKFLOWS, job, jobs, needs, condition, top

ROOT = Path(__file__).resolve().parent.parent
UNIT = ROOT / "crates" / "tun-helper" / "systemd" / "chisel-tun-helper.service"
DOC = ROOT / "docs" / "vpn-helper.md"
WORKFLOW = WORKFLOWS / "rust.yml"


def settings(text):
    """{key: [values]} of a unit file's `Key=value` lines."""
    found = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith(("#", "[")):
            key, value = line.split("=", 1)
            found.setdefault(key.strip(), []).append(value.strip())
    return found


class SystemdUnit(unittest.TestCase):
    def setUp(self):
        self.unit = settings(UNIT.read_text())

    def test_it_starts_the_helper_for_a_named_user_with_a_socket_directory(self):
        exec_start = self.unit["ExecStart"][0]
        self.assertIn("chisel-tun-helper", exec_start)
        self.assertTrue("--allow-user" in exec_start or "--allow-uid" in exec_start)
        self.assertEqual(self.unit["RuntimeDirectory"], ["chisel-tun-helper"])

    def test_it_holds_net_admin_and_nothing_else(self):
        self.assertEqual(self.unit["AmbientCapabilities"], ["CAP_NET_ADMIN"])
        self.assertEqual(self.unit["CapabilityBoundingSet"], ["CAP_NET_ADMIN"])
        self.assertEqual(self.unit["NoNewPrivileges"], ["yes"])

    def test_it_is_not_root(self):
        self.assertTrue("User" in self.unit or self.unit.get("DynamicUser") == ["yes"])
        self.assertNotIn("root", self.unit.get("User", []))

    def test_it_reaches_the_tun_device_and_unix_and_netlink_sockets_only(self):
        self.assertEqual(self.unit["DevicePolicy"], ["closed"])
        self.assertEqual(self.unit["DeviceAllow"], ["/dev/net/tun rw"])
        self.assertEqual(self.unit["RestrictAddressFamilies"], ["AF_UNIX AF_NETLINK"])
        self.assertEqual(self.unit["ProtectSystem"], ["strict"])
        self.assertNotIn("PrivateNetwork", self.unit, "the TUN is made in the host's namespace")


class Docs(unittest.TestCase):
    def test_the_install_guide_covers_what_an_admin_decides(self):
        text = DOC.read_text()
        for needle in (
            "chisel-tun-helper.service",
            "--allow-user",
            "SO_PEERCRED",
            "SCM_RIGHTS",
            "CAP_NET_ADMIN",
            "launchd",
            "Windows",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()

    def test_the_real_tun_test_runs_under_sudo_and_may_not_skip(self):
        test = job(self.text, "real-tun")
        self.assertIn("sudo", test)
        self.assertIn("real_tun", test)
        self.assertIn("SKIPPED", test, "the job must fail if the test skipped itself")

    def test_l3_end_to_end_runs_under_sudo_with_the_helper_and_may_not_skip(self):
        """crs-javd: both ends' TUNs through the real helper binary, chisel unprivileged."""
        test = job(self.text, "real-tun")
        self.assertIn("--test real_l3", test)
        self.assertIn("--features vpn", test)
        self.assertIn("cargo build -p chisel-rs-tun-helper", test)
        self.assertIn("CHISEL_TUN_HELPER_BIN=", test)
        self.assertIn("grep -q SKIPPED real_l3.log", test)

    def test_it_runs_when_either_end_of_l3_changes(self):
        """real_l3 drives the CLI, the client's and server's VPN and the tunnel's lanes."""
        changes = job(self.text, "tun-changes")
        for path in ("crates/cli/**", "crates/client/**", "crates/server/**", "crates/tunnel/**",
                     "crates/core/**"):
            with self.subTest(path=path):
                self.assertIn(f'"{path}"', changes)

    def test_a_gate_always_reports(self):
        gate = job(self.text, "tun-gate")
        self.assertIn("    name: TUN helper gate\n", gate)
        self.assertEqual(needs(gate), ["tun-changes", "real-tun"])
        self.assertEqual(needs(job(self.text, "real-tun")), ["tun-changes"])
        self.assertEqual(condition(gate), "always()")
        self.assertIn("ci-gate verdict", gate)

    def test_it_runs_when_the_helper_changes(self):
        changes = job(self.text, "tun-changes")
        self.assertIn("crates/tun-helper/**", changes)
        self.assertIn("BEFORE: ${{ github.event.before }}", changes)
        self.assertIn("ci-gate changes", changes)

    def test_it_runs_in_the_merge_queue(self):
        self.assertRegex(top(self.text), r"(?m)^  merge_group:")

    def test_every_action_is_pinned_by_commit_sha(self):
        for action in re.findall(r"uses: (\S+)", self.text):
            self.assertRegex(action, r"@[0-9a-f]{40}$", action)


class Crate(unittest.TestCase):
    """The helper is Linux-only (a TUN, SCM_RIGHTS, SO_PEERCRED): the other platforms of the
    workspace build must still compile the crate, so its library is empty there."""

    SRC = ROOT / "crates" / "tun-helper" / "src"

    def test_the_library_is_compiled_on_linux_only(self):
        self.assertIn('#![cfg(target_os = "linux")]', (self.SRC / "lib.rs").read_text())

    def test_the_other_platforms_get_a_binary_that_says_so(self):
        main = (self.SRC / "main.rs").read_text()
        self.assertIn('#[cfg(not(target_os = "linux"))]\nfn main()', main)

    def test_the_real_tun_test_is_linux_only(self):
        test = (ROOT / "crates" / "tun-helper" / "tests" / "real_tun.rs").read_text()
        self.assertIn('#![cfg(target_os = "linux")]', test)

    def test_the_startup_line_says_nothing_of_the_allowed_users(self):
        """CodeQL's rust/cleartext-logging taints the allowed-users list, through .len() too:
        the line names the socket only, and the users are in the helper's arguments."""
        main = (self.SRC / "main.rs").read_text()
        self.assertNotIn("allowed_uids.len()", main)
        self.assertNotRegex(main, r"eprintln!\([^;]*allowed_uids")


if __name__ == "__main__":
    unittest.main()
