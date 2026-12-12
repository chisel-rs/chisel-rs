"""Guards for the release documents: version, changelog, README, perf page and the
publishing flow (crs-5vip)."""

import json
import os
import re
import unittest

from script_module import load_script
from workflow_jobs import ROOT

RELEASE = load_script(ROOT / "scripts" / "release-version")
workspace_version = RELEASE.workspace_version



def read(name):
    return (ROOT / name).read_text()


# The README and the perf page must cite the recorded Bench run.
RUN_LINK = f"actions/runs/{json.loads(read('docs/bench/latest.json'))['run']['id']}"


class ReleaseDocs(unittest.TestCase):
    def test_workspace_version_matches_the_newest_changelog_entry(self):
        """Strict on main and for tags; elsewhere a prerelease of a later version passes."""
        problems = RELEASE.problems(workspace_version(), read("CHANGELOG.md"), RELEASE.releasing(os.environ))
        self.assertEqual(problems, [])

    def test_internal_crate_pins_are_the_workspace_version(self):
        text = read("Cargo.toml")
        cargo = workspace_version()
        pins = re.findall(r'(?m)^chisel-\w+ = \{ package = "chisel-rs-\w+", version = "=([^"]+)"', text)
        self.assertEqual(len(pins), 4)
        self.assertEqual(set(pins), {cargo})

    def test_changelog_states_known_limits(self):
        text = read("CHANGELOG.md")
        self.assertIn("Known limits", text)
        self.assertIn("go-rust", text)

    def test_perf_page_has_the_bench_results(self):
        text = read("docs/perf.md")
        self.assertNotIn("None recorded yet", text)
        self.assertIn(RUN_LINK, text)
        self.assertIn("throughput_100MB_MBps", text)

    def test_readme_relative_links_resolve(self):
        text = read("README.md")
        for target in re.findall(r"\]\((?!https?:|#|mailto:)([^)#\s]+)", text):
            self.assertTrue((ROOT / target).exists(), f"README links to missing {target}")

    def test_readme_documents_installing_the_release_archives(self):
        text = read("README.md")
        for needle in ("chisel-rs_", "SHA256SUMS", "sha256sum -c", "releases"):
            self.assertIn(needle, text)

    def test_readme_summarises_performance_and_links_the_run(self):
        text = read("README.md")
        self.assertIn(RUN_LINK, text)
        self.assertNotIn("215 tests", text)

    def test_readme_shows_all_four_combos(self):
        self.assertIn("| Metric | Better | go-go | rust-go | go-rust | rust-rust |", read("README.md"))

    def test_readme_explains_how_to_verify_a_release(self):
        """crs-wwxa.14: checksums, build provenance attestations and the SBOM."""
        text = read("README.md")
        for needle in ("gh attestation verify", "--repo chisel-rs/chisel-rs", "sbom.cdx.json", "SHA256SUMS"):
            self.assertIn(needle, text)

    def test_publishing_doc_says_the_release_workflow_makes_them_and_never_publishes(self):
        text = read("docs/publishing.md")
        for needle in ("SBOM", "attestation", "SHA256SUMS", "dry run", "draft"):
            self.assertIn(needle, text)


class PublishingTrigger(unittest.TestCase):
    """crs-5vip: v0.3.0's `release: published` run did start, and waited for approval."""

    def test_crates_workflow_still_starts_on_a_published_release(self):
        self.assertRegex(read(".github/workflows/crates.yml"), r"release:\n\s+types: \[published\]")

    def test_the_release_run_waits_for_the_crates_io_approval_and_both_docs_say_so(self):
        for name in ("docs/publishing.md", "docs/orchestration.md"):
            text = read(name).lower()
            for needle in ("waiting", "crates-io", "approve"):
                self.assertIn(needle, text, f"{name} does not mention {needle!r}")

    def test_publishing_doc_says_a_manual_run_leaves_the_waiting_run_to_cancel(self):
        text = read("docs/publishing.md").lower()
        self.assertIn("cancel", text)
        self.assertIn("workflow_dispatch", text)


class VpnHelperInstall(unittest.TestCase):
    """crs-lpu4: the helper ships in the Linux release archives."""

    def test_the_install_steps_start_from_the_release_archive_and_name_no_build_dir(self):
        text = read("docs/vpn-helper.md")
        install = text.split("## Install (Linux, systemd)")[1].split("\n## ")[0]
        self.assertIn("chisel-rs_", install)
        self.assertIn("SHA256SUMS", install)
        self.assertIn("chisel-tun-helper.service", install)
        # Building from source is the alternative, and says where cargo puts the binary.
        self.assertIn("cargo build --release -p chisel-rs-tun-helper", install)
        self.assertNotIn("install -m 0755 target/release/chisel-tun-helper", install)


def is_prerelease(version):
    return "-" in version


def released_minor():
    """The minor of the newest release: what users can depend on while dev carries a
    prerelease of the next one."""
    return ".".join(RELEASE.released(read("CHANGELOG.md"))[0].split(".")[:2])


def changelog_section(version):
    text = read("CHANGELOG.md")
    m = re.search(rf"(?ms)^## \[{re.escape(version)}\].*?(?=^## \[|\Z)", text)
    return m.group(0) if m else ""


def links_in(section):
    """The pull request numbers `section` links in full; fails on a bare or mislabelled one."""
    links = re.findall(r"\[#(\d+)\]\(https://github\.com/chisel-rs/chisel-rs/pull/(\d+)\)", section)
    assert all(a == b for a, b in links), "a link's text and number differ"
    assert not re.search(r"#\d{3}\b", re.sub(r"\[#\d+\]\([^)]*\)", "", section)), "a bare PR number"
    return {int(a) for a, _ in links}


def experimental_group(case, section):
    """The '### Experimental' group of a release's section."""
    m = re.search(r"(?ms)^### Experimental.*?(?=^### |\Z)", section)
    case.assertTrue(m, "no '### Experimental' group")
    return m.group(0)


class CurrentRelease(unittest.TestCase):
    """Holds for whichever version the workspace is at, a prerelease included."""

    def test_nothing_waits_under_unreleased_once_the_section_exists(self):
        if is_prerelease(workspace_version()):
            self.skipTest("a prerelease collects entries under [Unreleased]")
        text = read("CHANGELOG.md")
        m = re.search(r"(?ms)^## \[Unreleased\](.*?)(?=^## \[)", text)
        body = m.group(1) if m else ""
        self.assertNotRegex(body, r"(?m)^- ", "entries under [Unreleased] belong in the release section")

    def test_the_readme_embedding_snippet_names_the_released_minor(self):
        minor = released_minor()
        self.assertIn(f'chisel-rs = {{ version = "{minor}"', read("README.md"))

    def test_the_security_policy_supports_the_released_minor(self):
        minor = released_minor()
        self.assertRegex(read("SECURITY.md"), rf"(?m)^\| {re.escape(minor)}\.x\s+\| yes \|")

    def test_no_shipped_feature_is_described_as_planned(self):
        self.assertNotIn("is planned", read("docs/vpn.md"))
        self.assertNotIn("implementation in progress", read("docs/decisions/0011-dynamic-mappings.md"))

    def test_the_readme_lists_the_extensions_that_shipped(self):
        section = read("README.md").split("### Extensions (chisel-rs only)")[1].split("\n## ")[0]
        for needle in ("--control", "named pipe", "reverse", "TUN", "deny"):
            self.assertIn(needle, section)


class ReleaseNotes030(unittest.TestCase):
    """The v0.3.0 release notes (crs-jx96): grouped, with every PR linked."""

    def setUp(self):
        self.section = changelog_section("0.3.0")

    def test_the_section_is_dated_with_the_tag(self):
        self.assertTrue(self.section.startswith("## [0.3.0] - 2026-12-07\n"))

    def test_the_section_is_grouped_and_names_the_features(self):
        self.assertGreaterEqual(len(re.findall(r"(?m)^### ", self.section)), 6)
        for needle in ("--control", "named pipe", "VPN", "TUN", "chain", "throttl", "SBOM", "deny"):
            self.assertIn(needle, self.section)

    def test_the_section_links_pull_requests_in_full(self):
        self.assertGreaterEqual(len(links_in(self.section)), 40)

    def test_the_section_covers_the_late_prs_and_keeps_no_pending_list(self):
        """Release prep lists every PR that landed after the first draft (crs-jx96)."""
        self.assertNotIn("Pending when", self.section)
        late = {308, 313, 316, 317, 318, 320, 321, 322, 325, 327, 328}
        self.assertEqual(late - links_in(self.section), set())

    def test_the_tun_fd_flag_is_not_described_as_missing(self):
        self.assertNotIn("has no `--vpn-tun` flag", read("docs/vpn.md"))
        self.assertIn("--vpn-tun-fd", self.section)


# Every pull request merged into dev after the v0.3.0 tag (crs-2o12).
MERGED_FOR_040 = """330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352
353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 374 375 376"""


class ReleaseNotes040(unittest.TestCase):
    """The v0.4.0 release notes (crs-2o12)."""

    def setUp(self):
        self.section = changelog_section("0.4.0")

    def test_the_section_is_dated_with_the_tag(self):
        self.assertTrue(self.section.startswith("## [0.4.0] - 2026-12-10\n"))

    def test_the_section_is_grouped_and_names_the_features(self):
        self.assertGreaterEqual(len(re.findall(r"(?m)^### ", self.section)), 5)
        for needle in ("--require-pq", "mTLS", "DNS", "discovery", "ping", "reload", "QUIC", "`ext`"):
            self.assertIn(needle, self.section)

    def test_every_merged_pull_request_is_linked(self):
        wanted = {int(n) for n in MERGED_FOR_040.split()}
        self.assertEqual(wanted - links_in(self.section), set())

    def test_unfinished_work_is_listed_as_experimental_and_off(self):
        group = experimental_group(self, self.section)
        for needle in ("off by default", "QUIC", "`ext`", "certificate"):
            self.assertIn(needle, group)


# Every pull request merged into dev after the v0.4.0 release merge (crs-w52w).
MERGED_FOR_041 = "372 373 379 380 381 382 383 384 385 386 388 389 390 391 392 394"


class ReleaseNotes041(unittest.TestCase):
    """The v0.4.1 release notes (crs-w52w)."""

    def setUp(self):
        self.section = changelog_section("0.4.1")

    def test_every_merged_pull_request_is_linked(self):
        wanted = {int(n) for n in MERGED_FOR_041.split()}
        self.assertEqual(wanted - links_in(self.section), set())

    def test_the_groups_lead_with_what_a_user_sees(self):
        heads = re.findall(r"(?m)^### (.+)$", self.section)
        self.assertEqual(
            heads[:4],
            ["Help", "Setting boxes up", "Two sites with the same LAN", "QUIC"],
        )

    def test_unfinished_work_is_listed_as_experimental_and_off(self):
        group = experimental_group(self, self.section)
        for needle in ("off by default", "certificate", "`ext`", "bundle", "QUIC"):
            self.assertIn(needle, group)

    def test_whats_new_help_names_the_features_of_this_release(self):
        text = read("crates/cli/src/help/topics/whats-new.txt")
        for needle in ("chisel help setup", "REAL=VIRTUAL"):
            self.assertIn(needle, text)


class ForkVersion(unittest.TestCase):
    """crs-2o12: a published chisel-rs-russh version is never re-patched. Patch 17 landed after
    0.65.5 was published, and publishing skips a version crates.io already has."""

    def test_the_fork_version_carries_every_patch(self):
        notes = read("vendor/russh/CHISEL_PATCHES.md")
        version = re.search(r'(?m)^version = "([^"]+)"', read("vendor/russh/Cargo.toml")).group(1)
        highest = max(int(n) for n in re.findall(r"(?m)^### (\d+)\. ", notes))
        history = " ".join(notes.split("## Patches")[0].split())
        self.assertRegex(history, rf"{re.escape(version)} \(chisel-rs [\d.]+\) adds (\d+ to )?{highest}\b")
        self.assertNotIn("Unreleased: it goes out with", notes)
        root = re.search(r'(?m)^russh = \{ package = "chisel-rs-russh", version = "([^"]+)"', read("Cargo.toml"))
        self.assertEqual(root.group(1), version)


if __name__ == "__main__":
    unittest.main()
