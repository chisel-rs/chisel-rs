"""Guard: the client's packet-device engine is an additive cargo feature, covered on and off.

Decision 0007 §8 and §9 (crs-10g.3): the `vpn` feature of `chisel-rs-client` (and `chisel-rs`)
brings in smoltcp, the userspace TCP/IP stack that terminates a packet device's TCP and UDP.

- it is off by default, so plain builds and embedders that use userspace mode or no VPN do
  not compile smoltcp;
- it only adds: with it on or off the public API is the same, and the engine is the code a
  device's channel runs through;
- CI builds, lints and tests it on (`rust.yml`), and semver-checks the API with all features
  on as well as the default ones (the `Rust` workflow, checked in test_semver_checks.py).
"""

import unittest

from crate_manifest import manifest
from workflow_jobs import job, one_line_runs, workflow


class VpnFeature(unittest.TestCase):
    def test_the_client_feature_is_off_by_default_and_brings_in_smoltcp_and_libc(self):
        client = manifest("client")
        self.assertEqual(client["features"]["vpn"], ["dep:smoltcp", "dep:libc"])
        self.assertNotIn("default", client["features"])
        self.assertTrue(client["dependencies"]["smoltcp"]["optional"])

    def test_chisel_rs_forwards_it_and_does_not_default_to_it(self):
        features = manifest("cli")["features"]
        self.assertEqual(features["vpn"], ["client", "chisel-client/vpn"])
        self.assertNotIn("vpn", features["default"])

    def test_ci_builds_lints_and_tests_it_on(self):
        text = workflow("rust.yml")
        for name in ("features", "os"):
            for command in (
                "cargo clippy -p chisel-rs-client --all-targets --features vpn -- -D warnings",
                "cargo test -p chisel-rs-client --features vpn",
                "cargo clippy -p chisel-rs --all-targets --features vpn -- -D warnings",
                "cargo test -p chisel-rs --features vpn --test tun_fd",
            ):
                with self.subTest(job=name, command=command):
                    self.assertIn(command, one_line_runs(job(text, name)))


if __name__ == "__main__":
    unittest.main()
