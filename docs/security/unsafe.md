# Unsafe code (crs-wwxa.5)

chisel-rs has almost no `unsafe`. This page is the inventory, and `scripts/unsafe-check`
keeps it true: CI runs it on every push (the `Commit lint` workflow), and it is also a test,
`test_unsafe_check.py`, so `python3 -m unittest discover -s scripts -p 'test_*.py'` runs it.

## The rule

- A crate that needs no `unsafe` says `#![forbid(unsafe_code)]` at each root (`lib.rs`,
  `main.rs`): `chisel-rs-server`, `chisel-test-keys`.
- A crate that needs some says `#![deny(unsafe_code)]`, and only the module that needs it
  says `#[allow(unsafe_code)]`: `chisel-rs` (cli, its Windows control pipe), `chisel-rs-core`,
  `chisel-rs-tunnel`, `chisel-rs-client`, `chisel-rs-tun-helper` (Linux only).
- Every `unsafe` is listed in [unsafe-sites.txt](unsafe-sites.txt) with its file, how many
  there are, and a test that exercises it; has a `// SAFETY:` comment within six lines above;
  and the named test must exist. A new `unsafe`, one removed but still listed, a count that
  differs, a missing comment, or a crate root without its attribute fails the check. Adding an
  `unsafe` therefore means a reviewed edit to the list.
- The scan covers `crates/`, `fuzz/`, `vendor/russh/src` and `vendor/russh/tests`, ignoring
  comments and strings.

## Inventory

| Site | What | Why it is sound | Test |
|---|---|---|---|
| `crates/client/src/vpn/tun.rs` | `open`, `fcntl`, `ioctl` (`TUNSETIFF`, `SIOCGIFMTU`, `TUNSETOFFLOAD`), `socket`, `read` and `write` on a TUN's descriptor, `OwnedFd::from_raw_fd`, `AsyncFd::register_with_interest` (Linux, `vpn` feature): the unprivileged attach to an admin-created TUN as the VPN's packet device (decision 0007 §8, crs-10g.4), and the adoption of a descriptor a launcher passed down (`fcntl(F_DUPFD_CLOEXEC)`, `ioctl(TUNGETIFF)`, crs-a30v), and the same `TUNGETIFF` on a descriptor given to `from_fd`, to see whether it carries offloaded frames (crs-6jii), plus a `dup2` of `/dev/null` over the pump's descriptor on drop so the device is released at once (crs-s0w7), a `recvmsg` with `SCM_RIGHTS` for the TUN helper's replies (crs-rqvn), a `poll` for the helper connection's hang-up (crs-javd), one `geteuid` in a test, and an `fcntl(F_GETFL)` in a test that reads back the flags a registered device set (crs-siln) | every raw descriptor is fresh from its own call and checked before use, then owned by an `OwnedFd` that closes it; each `ioctl` gets a valid, initialised `ifreq` (`TUNSETOFFLOAD` takes its flags by value, on the descriptor `Tun` owns, and its failure only leaves the device without large frames); reads and writes use buffers valid for the length passed; the device is opened by name only, never created; an inherited descriptor is duplicated (`F_DUPFD_CLOEXEC` only reads it), so the caller's stays open and the duplicate is owned by an `OwnedFd`, and it is used only after `TUNGETIFF` says it is a TUN without packet information; the `dup2` target is the descriptor number of an `OwnedFd` that the pump's `TunTasks` keeps open, so the number cannot have been reused, and it waits for every call in flight on the descriptor before it swaps it (crs-siln); `recvmsg` for the TUN helper's reply (`recv_with_fd`, crs-rqvn) gets an `iovec` and a control buffer valid through the call, takes every `SCM_RIGHTS` descriptor into an `OwnedFd` once, and fails on `MSG_CTRUNC`; the caller (`TunHelper`) takes one descriptor, only with the reply to `open-tun`, and refuses any other (crs-javd); `poll` for `POLLRDHUP` (`hang_up`) gets one initialised `pollfd`, valid through the call, for a descriptor the caller's `UnixStream` keeps open, and reads nothing from it, so the helper's replies still go to the commands (crs-javd); a test-only `sendmsg` (`send_with_fds`) plays the helper in tests, with an `iovec` over the bytes it sends and a control buffer larger than `CMSG_SPACE` of the descriptors it copies in | `a_real_tun_carries_packets_both_ways`, `a_real_tun_can_be_opened_offloaded` and `an_inherited_fd_of_a_real_tun_is_the_device` (the `real TUN (Linux)` CI lane, with `dropping_the_tasks_releases_the_descriptor_at_once`, `packets_are_pumped_both_ways` on a socketpair and `crates/client/tests/tun_fd.rs`, and the CLI's `helper_tests`, which receive a descriptor from the real helper's connection handling; `commands_after_the_watch_starts_still_get_their_replies` for `hang_up`, and `crates/cli/tests/real_l3.rs` end to end) |
| `crates/tun-helper/src/fdpass.rs` | `sendmsg` and `recvmsg` with an `SCM_RIGHTS` control message, the `CMSG_*` macros, `OwnedFd::from_raw_fd` (Linux): the helper hands a TUN's descriptor to its client | the control buffer is aligned for a `cmsghdr` and sized by `CMSG_SPACE` for one descriptor (asserted); the iovec points at a live buffer of the length passed; every descriptor of each `SCM_RIGHTS` header the kernel filled (walked with `CMSG_NXTHDR`) is owned at once by an `OwnedFd`, so none leaks, and a truncated control message is an error | `a_descriptor_crosses_a_socketpair_with_its_message` |
| `crates/tun-helper/src/linux.rs` | `ioctl` (`TUNSETIFF`, and `TUNSETOFFLOAD` for a `vnet-hdr` device) on the `/dev/net/tun` descriptor the helper just opened (Linux, `CAP_NET_ADMIN`) | the `ifreq` is a live, zero-initialised struct of the layout `TUNSETIFF` reads, with a name checked shorter than `IFNAMSIZ`; `TUNSETOFFLOAD` takes a fixed flag set by value, never one from the client, and its failure fails the open | `a_tun_gets_its_mtu_address_and_routes_and_they_go_with_it`, `an_offloaded_tun_carries_the_offload_header_and_a_plain_one_does_not` (the `real-tun` CI job, under sudo) |
| `crates/tun-helper/src/main.rs` | `getpwnam` for `--allow-user` (Linux) | the name is a NUL-terminated `CString`; the result is checked for null and its uid copied out before another libc call can reuse the record | `a_user_name_is_its_uid_and_an_unknown_one_is_an_error` |
| `crates/tun-helper/src/server.rs` | `getsockopt(SO_PEERCRED)` for the peer's uid, and `getuid` in tests (Linux) | `ucred` is all integers, so a zeroed one is valid; the length passed is its size, which the kernel fills at most | `the_peers_uid_is_the_kernels` |
| `crates/tun-helper/src/statedir.rs` | `geteuid`, and `openat`, `unlinkat` and `renameat` relative to the NAT state file's directory descriptor, with `OwnedFd::from_raw_fd` on what `openat` returned (Linux) | `geteuid` has no preconditions; the directory descriptor lives as long as the `StateDir` that holds it, the names are NUL-terminated `CString`s, the mode is passed as `openat`'s variadic argument, and a descriptor `openat` returned is owned by nothing else | `a_planted_fifo_or_huge_state_file_is_refused` |
| `crates/tun-helper/tests/real_nat.rs` | `geteuid`, in a test that runs only as root | `geteuid` has no preconditions | `the_table_and_forwarding_are_set_and_removed` |
| `crates/tun-helper/tests/real_tun.rs` | `geteuid`, and `ioctl(TUNGETIFF)` to read a TUN's flags, in tests | `geteuid` has no preconditions; the `ifreq` is live and of the layout `TUNGETIFF` fills, on a TUN descriptor the test owns | `a_tun_gets_its_mtu_address_and_routes_and_they_go_with_it` |
| `crates/core/src/errno.rs`, `windows::format_message` | `FormatMessageW` (Windows only): the system text of an OS error, as Go prints it | `buf` is a live `[u16; 300]` writable for its whole length, which is the length passed; no source and no arguments are passed (`IGNORE_INSERTS`), so no pointer from the caller is read; the result is bounded by `n <= buf.len()` | `windows_tests::format_message_asks_for_us_english` (runs on the Windows lane) |
| `crates/tunnel/src/udp.rs`, `windows::no_icmp_unreachable_errors` | `WSAIoctl` (Windows only): turns off the ICMP-unreachable reset on a UDP socket, as Go does | the handle comes from an owned `AsRawSocket`, so it is valid for the call; the input is a 4-byte `u32` that outlives it; no output buffer and no overlapped I/O, so nothing is written or kept after return | `a_bound_socket_does_not_report_icmp_port_unreachable` (fails on Windows without the call) |
| `crates/cli/src/cmd/control/windows.rs` | Win32 calls (Windows only) for the control pipe: the process token's user SID, the owner-only security descriptor, the pipe's client process, and `create_with_security_attributes_raw` | every out-pointer is a live local of the type the call fills; the TOKEN_USER buffer is `len` bytes, 8-aligned, as the first call reported; the SID text and the descriptor come from calls that want `LocalFree`, freed once (the descriptor in `Drop`); handles are owned by a `Handle` that closes them; the SECURITY_ATTRIBUTES and the descriptor in it outlive the create call | `control_pipe_speaks_json_lines` (runs on the Windows lane) |
| `crates/core/tests/fleet_releases_scale.rs` | a `GlobalAlloc` that wraps `System`, counting live and peak bytes, in the release budget test's own binary | `alloc` and `dealloc` pass the caller's pointer and layout to `System` unchanged, and only count; the counters are atomics and a failed allocation (null) is not counted | the test itself, `a_50000_node_release_is_built_signed_kept_and_proved_within_budget` |
| `crates/cli/tests/logging.rs` | `std::env::set_var` (edition 2024 makes it unsafe), in one test | the one environment write in that test binary, made before the server it configures starts a thread; nothing else there reads or writes the variable | the test itself, `tls_handshake_errors_reach_the_sink_without_a_prefix` |
| `vendor/russh/src/server/encrypted.rs` | `pointer::offset_from` to find where a public-key signature's signed data ends | both pointers are into the same packet allocation (`pos0` is derived from a slice of `original_packet`) | `a_known_key_authenticates_with_an_empty_or_matching_username` (a real public-key login) |

The two Windows sites are compiled only on Windows, so Linux builds never contain them; the
Windows lane (docs/conformance-platforms.md) builds and tests them.

## Vendored russh

The patches in `vendor/russh/CHISEL_PATCHES.md` add no `unsafe`. The one block in the vendored
tree came with the import of russh 0.65 (`git log -S offset_from`), not from a chisel patch,
and is listed so a new one cannot appear unseen. russh upstream's other code is not audited here.

## Not covered

- Dependencies' `unsafe` (ring, tokio, smoltcp, windows-sys, and so on): that is a supply-chain
  question for `cargo-deny` (crs-wwxa.1) and, if wanted later, `cargo-geiger`. The grep check
  was chosen because it needs nothing installed and is exact about our own tree.
