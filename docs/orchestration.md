# Orchestration

One long-running **orchestrator** session (Opus) dispatches beads to **worker** sessions (Sonnet), one bead per worker. It then integrates their pull requests one at a time, as expert coder and code reviewer.

Every session runs locally on the maintainer's laptop (see "Where sessions run" in AGENTS.md), started with Remote Control so it shows up in the Claude app.

## Starting the orchestrator
In a terminal on the laptop:
```bash
cd ~/code/chisel-rs/chisel-rs && claude --remote-control
```
Then tell it to act as the chisel-rs orchestrator per this file, and to self-pace its ticks with `/loop`.

## Launching a worker
Each worker runs in its own tmux window, in its own worktree, so the orchestrator can start it, message it, and later end it:
```bash
id=<bead-id>
git -C ~/code/chisel-rs/chisel-rs fetch origin
git -C ~/code/chisel-rs/chisel-rs worktree add ~/code/chisel-rs/chisel-rs-wt/$id -b bead/$id origin/dev
sed -e "s/{BEAD_ID}/$id/g" -e "s/{BEAD_TITLE}/<title>/" docs/worker-prompt.md > ~/code/chisel-rs/chisel-rs-wt/$id.prompt
win=${id//./_}   # tmux reads "crs-05d.7" as window "crs-05d", pane 7, so the window name has no dots
tmux new-window -d -n "$win" -c ~/code/chisel-rs/chisel-rs-wt/$id \
  "claude --model sonnet --permission-mode default \"\$(cat ~/code/chisel-rs/chisel-rs-wt/$id.prompt)\""
```
- Run it inside the tmux session `chisel` (`tmux new-session -d -s chisel` if it doesn't exist).
- Workers run in default permission mode, set explicitly: the user's own config may default to auto mode. The project's `.claude/settings.json` allowlist covers the routine commands; a worktree gets it from `origin/dev`.
- Do not pass `--remote-control`. It takes an optional session name and swallows the prompt argument (session creation then fails with a 400). Follow workers through tmux, their bead notes and their PRs. Retest before adding it back.
- To send a worker a message: `tmux send-keys -t chisel:$win '<message>' Enter`. For a long or multi-line message, `tmux load-buffer <file>`, then `tmux paste-buffer -t chisel:$win`, then `tmux send-keys -t chisel:$win Enter`.
- To read where it is: `tmux capture-pane -p -t chisel:$win | tail -40`, its bead notes, and its PR.
- A worker stopped at a permission dialog can't take a message: the dialog takes the keystrokes. Approvals are the user's. `Escape` declines the dialog, which is safe.
- Check each worker's pane for "using usage credits" every tick. If it shows, stop sending work to workers until the allowance resets.
- Ending a worker (only after the user approves): `tmux kill-window -t chisel:$win`, then `git -C ~/code/chisel-rs/chisel-rs worktree remove ~/code/chisel-rs/chisel-rs-wt/$id` and delete the prompt file.
- `bd` works from any directory (the wrapper runs from `/beads`), but it runs Docker, so Claude sessions must run it outside the bash sandbox (the project settings exclude it).

## Orchestrator tick (about every 30 min)
1. **Usage guard.**
   - Check usage (`/usage`). If a limit is reached, or extra usage would be needed, do nothing and wait until just after the reset. Never run on credit.
   - Respect the user's weekly cap, and pause dispatch above about 80% of the 5-hour window. The user runs other sessions on the same allowance.
2. **Sync.** `bd sync`, and `git fetch origin` in the main clone.
   - **Dev health.** Read the latest push runs on `dev` (see "CI tiers"). If one is red, stop queueing PRs, file a P0 bead for the failure, and queue nothing but its fix until `dev` is green again.
3. **Integrate open PRs, one at a time, oldest first.** For each PR whose bead carries a `READY FOR ARCHIVAL` note:
   - **Review** the diff as a senior reviewer:
     - correctness and parity with the Go reference;
     - the red (`test:` with failure output) → green → refactor history, with refactor mandatory;
     - any weakened, skipped or deleted assertions, and any removed expectation lines;
     - test quality, naming and structure.
   - **Assess integration.** Does it fit the surrounding code? Does it duplicate something? Does landing it call for a wider refactoring? Do small refactors as a commit on the branch before merging. Larger ones become a bead.
   - **Refactors handed up.** If the PR has a "Refactor handed up" section, review that code in depth and do the refactor on the branch before merging; if it is too large for this PR, raise a bead and send the cycle back for a smaller real refactor.
   - **Test before merging.** In the main clone, check out the branch, rebase it on the latest `dev`, check the tier the PR states (raise it if the change deserves more) and run what `scripts/risk-tier` prints for it. At T3 that is:
     - at the repo root: `cargo fmt --check`, clippy `--all-targets -D warnings`, and test (`CARGO_BUILD_JOBS=4`: the machine is shared), then CI's `vpn` and `ext` feature builds as printed;
     - in `conformance/`: `go test ./...` in a clean env;
     - `go test ./...` in `upstream/chisel/`, if the Go original was touched;
     - `make ratchet` once;
     - the `scripts/` unittests;
     - commit-lint.
   - **Decide.**
     - If it's not ready, comment on the PR with specific feedback, add a note to the bead, and send the worker back with `tmux send-keys` (see "Launching a worker").
     - If it is ready, merge it into `dev` with a merge commit (`merge_method=merge`; never rebase-merge or squash), so the red/green/refactor commits stay visible with their original SHAs. Delete the branch, close the bead, triage the follow-ons, and `bd sync`.
   - Only after a PR has merged does the next one get rebased onto the new `dev` and tested.
4. **End each approved worker (one session per bead, AGENTS.md).** Once a worker's PR is approved, read its new-bead suggestions (file any it missed), check its worktree holds nothing uncommitted or unpushed, and archive the session. The maintainer approved this once for every worker; ending a worker with unfinished work still needs the user's approval.
5. **Dispatch.** Fill free slots (at most five workers) from `bd ready`: no epics, highest priority first, skipping `needs-human` beads. Set the bead to in_progress with assignee `worker:<bead-id>`, `bd sync`, and launch a **new** worker session for it as above, adding context that names the parallel workers. Never hand a finished worker a second bead.
6. **Wrap-up.**
   - Delete leftover merged branches, and remove worktrees of ended workers (`git worktree prune`).
   - Close epics whose children are all closed.
   - Every few ticks, compact old closed beads (`bd compact`).
   - Raise follow-on beads for improvements to the system, platform or process.
   - `bd sync` last.
   - Report to the user: PRs reviewed and merged, PRs sent back, follow-ons, workers awaiting approval to end, usage.

Only the orchestrator dispatches, merges PRs and closes beads. Changes the orchestrator makes itself, to docs or tooling, also go through a branch and PR, tested before merge.

## Branches
- **`dev`** is where work lands: every worker branch is cut from `origin/dev`, rebased on it, and merged into it by a PR with a merge commit.
- **`main`** takes only release merges (below). Each release tag is cut from `main`. Nothing else is pushed or merged to it.
- Both branches are permanent: never delete them, never force-push them.
- The repository's default branch stays `main`, so the README, release links and scheduled workflows (nightly platform lanes, weekly Bench, fuzz, CodeQL) keep running on released code. A PR opened in the web UI therefore defaults to `main`: retarget it to `dev`. Workers use `gh api ... -f base=dev`.

## Releases
A release is a merge of `dev` into `main`, then a tag on that merge commit.
1. **On `dev`, through a bead PR as usual:** bump the crate versions and write the CHANGELOG section, then run the pre-release checks (`docs/publishing.md`).
2. **Release PR:** open a PR from `dev` into `main` (`gh api repos/chisel-rs/chisel-rs/pulls -f title='Release vX.Y.Z' -f head=dev -f base=main -f body=...`). Wait for its checks: every required one, gates included (see "Branch protection").
3. **Merge with a merge commit** (`merge_method=merge`). Never squash or rebase: `main`'s first-parent history is then one merge per release, and every commit on `dev` keeps its SHA. `main`'s tree after the merge is exactly `dev`'s.
4. **Tag `main`:** `git fetch origin && git tag -a vX.Y.Z -m 'chisel-rs vX.Y.Z' origin/main && git push origin vX.Y.Z`. `release.yml` drafts the GitHub release; publishing it starts `Publish crates`, whose publish job **waits** for the maintainer to approve the `crates-io` environment (the user approves it; `docs/publishing.md`).
5. **Nothing flows back.** `dev` is an ancestor of `main` after the merge, so the next release merge is conflict-free and `dev` needs no back-merge. That is why `main`'s ruleset does not require "branch up to date": `dev` never contains the previous release's merge commit, and `main` only ever takes `dev`. (The binary's version comes from `Cargo.toml`, not from `git describe`, so `dev` not seeing the tag changes nothing.)

**Platforms (crs-c0dy, maintainer ruling 2026-12-14).** Linux is the release; macOS and Windows are nice to have. Their CI jobs (`os` and `ci-test-os` in `rust.yml`, and the conformance platform lanes) run on every change and report, but no gate needs them, so they never block a merge. In `release.yml` the four Linux archives and the two SBOMs are required. A macOS or Windows build that fails is left out of the release: the checksums job names it in the run summary, and the draft release's notes open with "Not in this release: …". It follows as a later update (v0.5.x). Read that line on the draft before publishing it.

The user approves each release; the orchestrator prepares the release PR and hands it over (merges need the user, see AGENTS.md).

### Release-merge dry run
Check a release merge locally before opening the release PR, in a scratch clone so neither branch moves. Clone from GitHub: a clone of the main clone would take its local `main` and `dev` branches, which may be behind `origin`.
```bash
S=$(mktemp -d)/rel && git clone -q https://github.com/chisel-rs/chisel-rs.git "$S" && cd "$S"
git switch -q -c rel-main origin/main && before=$(git rev-parse HEAD)
git merge --no-ff --no-edit -m "Merge dev for release vX.Y.Z (dry run)" origin/dev
test "$(git rev-parse HEAD^{tree})" = "$(git rev-parse origin/dev^{tree})" && echo "tree == dev"
test "$(git rev-parse HEAD^1)" = "$before" && echo "first parent == old main"
git merge-base --is-ancestor origin/dev HEAD && echo "dev fully on main"
python3 scripts/commit-lint "$before" HEAD   # the range the push to main will lint
```
All three checks print, the merge has no conflicts (`main` only ever moves by these merges, so it can't conflict), and commit-lint exits 0. Nothing is pushed or tagged; delete the scratch clone afterwards.

## CI tiers
The checks run in tiers (crs-4ooh.1), so the merge queue stays fast and a problem on `dev` is still found early. The required checks keep their names in every tier: a job a tier leaves out is skipped, and its gate reports the skip as a pass.
- **Pull request:** the full suite. Each part is path-filtered, so a docs-only or scripts-only PR skips the Rust and conformance matrices (`scripts/` has its own unit tests in Checks, and the upstream Go tests run only when `upstream/chisel` changes); the gates still report.
- **Merge queue (`merge_group`):** the fast gate, about 10 minutes on an idle runner pool: `fmt, clippy`, the workspace tests as four parallel nextest partitions of one build (`build tests (nextest archive)`, `test (partition i/4)`, crs-pl8a) and `doctests` (the vpn, ext and ui feature builds in `features` skip), `Conformance smoke (go-rust, rust-rust)` (it builds both binaries, runs the whole parity suite once for the two combos with a Rust server, and ratchets them), the control plane's fmt, clippy and test when `apps/control-plane` changed, and the cheap repository checks (commit lint, the scripts tests, spelling, gitleaks, cargo-deny, govulncheck and the GUI frontend's checks when their paths changed). CodeQL's `Analyze` jobs report but analyse nothing. A merge group is path-filtered from its base (`merge_group.base_sha`), so a docs-only entry skips the Rust and conformance gates too. Everything else (rustdoc, vendored russh, macOS and Windows, the real TUN, the upstream Go tests, semver, the crates dry run, fuzz, the conformance tooling tests, the two lane shards, the Go and Rust coverage and the e2e topology suite) is skipped there.
- **Push to `dev` (and `main`):** the full suite, path-filtered from the push's `before`. It gates nothing (the queue has already merged), so a red run is a broken `dev`.
- **Nightly:** Rust at 01:47 UTC (fuzz included) and conformance at 02:23 UTC (the Linux lanes and the macOS and Windows lanes) run everything whatever changed, alongside `nightly.yml`'s sanitizers, slow lane and the weekly VPN bench (WAN profiles) and long fuzz, and `bench.yml`'s weekly perf run. GitHub runs timers on the default branch, `main`, so these check released code against today's toolchains; `dev` is covered by its pushes.
- The Linux conformance lanes run as one job per lane (`Suite (parity)`, `Suite (extended)`, the latter with the extension suite), all four combos side by side in each, every test twice, each lane ratcheting its own results.

**Reading `dev`'s health (the sweep).** Every push run reports its result on the `dev` commit: `Rust (push)` and `Checks (push)` sum up their workflows, `Conformance gate` and `E2E gate` theirs. Check the newest run of each workflow:
```bash
gh run list --branch dev --event push --limit 20 --json workflowName,headSha,status,conclusion,url \
  -q 'group_by(.workflowName)[] | .[0] | select(.conclusion != "success" and .conclusion != "") | [.workflowName, .conclusion, .headSha[:9], .url] | @tsv'
```
No output means every workflow's newest finished-or-running push run on `dev` is green or still running. A line is a red `dev`: open its URL, and the failed job's summary names the failing tests (`go run ./cmd/summary`) or step.

## Branch protection
Set by the maintainer (admin rights). One ruleset per branch, both **active** with no bypass actors (not even organisation admins: every session acts with the maintainer's `gh` login, so a bypass would also let any session push to `dev` or `main`):
- **`dev`:** restrict deletions; block force pushes; require a pull request before merging, with merge commits as the only allowed merge method (0 approvals: the orchestrator reviews, and merges need the user), and extra approval for unattributed changes; require status checks to pass (not "branch up to date": the merge queue already tests each PR on the latest `dev`); the merge queue (merge commits, up to 4 per group, 5 built at once, a 120-minute check timeout); code scanning (CodeQL: a security alert of high or higher, or an error, blocks); code quality (errors block).
- **`main`:** the same rules without the merge queue, and also without "branch up to date" (step 5 of "Releases" says why). Its pull requests come only from `dev`.
- Required checks, for both: `Commit messages and red/green order`, `scripts/ unit tests` (Commit lint), `Spelling`, `Analyze (actions)`, `Analyze (go)`, `Analyze (python)`, `Analyze (rust)` (CodeQL), and the gates `CI gate`, `Conformance gate`, `Crates gate`, `Deny gate`, `Fuzz gate`, `Rust gate`, `Semver gate`, `Coverage gate`. All of them start on every pull request: a required check that never starts blocks the merge. (The `Deny gate` is not yet in either ruleset's list, crs-bfna; add it there to match.)
- The gates (crs-rgax): CI, Conformance, the crates dry run, Deny (cargo-deny, `deny.toml`), Fuzz, Rust and Semver are path-filtered, so each filters pull requests in a `Path filter` job instead of on its trigger, and ends with an always-running gate job (`scripts/ci-gate`). The gate passes when its workflow's jobs passed or the filter skipped them, and fails when one failed or was cancelled. So require the gate, never a job behind a filter (`fmt, clippy`, `test (partition 1/4)`, `Conformance ratchet`, `Build & Test`, `Dry run`): on a docs-only pull request those are skipped. The Conformance gate does not wait for `Go coverage gap report` (advisory, pf-wrt). Fuzz's gate waits for the replay and for each target's instrumented seed replay (blocking by design); its 60 s of random fuzzing stays advisory.
- **One check per workflow (crs-cywa), for the maintainer to switch to:** once the jobs are on `dev` and `main`, each ruleset's list can shrink to `Checks required`, `Rust required` and `Conformance gate`. `Checks required` stands for commit lint, the scripts tests, spelling, the four `Analyze` jobs and the Deny gate; `Rust required` for the Rust, CI, Semver, Crates, Fuzz and Coverage gates, and the Control plane gate (decision 0023 §2.2: the control plane's own workspace in `apps/control-plane`, a gate no ruleset names, so `Rust required` is the only check that blocks on it). They report under those names only on pull requests and merge groups. The list below stays valid until then.
- The `required_status_checks` rule, for both rulesets:
  ```json
  {
    "type": "required_status_checks",
    "parameters": {
      "strict_required_status_checks_policy": false,
      "required_status_checks": [
        {"context": "Commit messages and red/green order"},
        {"context": "scripts/ unit tests"},
        {"context": "Spelling"},
        {"context": "Analyze (actions)"},
        {"context": "Analyze (go)"},
        {"context": "Analyze (python)"},
        {"context": "Analyze (rust)"},
        {"context": "CI gate"},
        {"context": "Conformance gate"},
        {"context": "Crates gate"},
        {"context": "Deny gate"},
        {"context": "Fuzz gate"},
        {"context": "Rust gate"},
        {"context": "Semver gate"},
        {"context": "Coverage gate"}
      ]
    }
  }
  ```
- **Rust coverage (crs-cctq).** `Rust coverage` (in rust.yml, behind the `Coverage gate`, which `Rust required` stands for) runs `cargo llvm-cov` over the workspace tests, the vpn and ext feature runs added, and fails below 90% of lines (`cargo llvm-cov report --fail-under-lines 90`; 93.4% on 2026-12-13). Tests, fuzz and the vendored russh are out of the number. The job summary has a per-crate table and the `rust-coverage` artifact the HTML and lcov, both written before the floor is checked. A failing test only warns there (the `rust` job reports it), so a flake never hides the number. Pull requests are path-filtered; pushes to `main` and `dev` run it as an advisory record; the merge queue and the timer skip it. Run it locally with `make coverage-rust`. Nothing is uploaded to GitHub (its coverage rule needs the paid Code Quality).
- Repository settings: allow merge commits only (turn off rebase merging; squash is already off). Keep "automatically delete head branches" on: it never deletes `dev` or `main` (the rulesets block that), only the merged `bead/*` branches. **Set the `dev` ruleset before the first release PR:** without it, merging a `dev` → `main` PR auto-deletes `dev`.

## Worker contract
See docs/worker-prompt.md. In short:
- Work only in its own worktree, on `bead/<id>`, with strict red/green/refactor.
- Push the branch (a local branch named `bead/<id>`, pushed by name: `git branch -f bead/<id> HEAD && git push -u origin bead/<id>`, later `git push --force-with-lease origin bead/<id>`; never `HEAD:refs/heads/...`, which the allowlist doesn't match) and open a PR against `dev`. Never push to `dev` or `main`, and never merge its own PR.
- Wrap up: close loose ends, raise follow-on beads, and run `bd sync` as the last action.
- Report in the PR body and as a bead note ending `READY FOR ARCHIVAL`.
- Never end its own session.
