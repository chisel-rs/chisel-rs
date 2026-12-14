# Reloading files while running

Every management file is read again while the program runs, with one deliberate exception (the
server's host key). A bad file at **start** is fatal; a bad file on **reload** is logged and the
previous good value stays, so a half-written edit never takes a server down. This page is the one
table of how each file behaves. The behaviour rows are in [behaviour.md](behaviour.md).

## The table

| File | Flag | Reload | What a reload does | Row |
|---|---|---|---|---|
| authfile | `--authfile` (server) | watched | new connections and **new channels** of connected clients use it; live sessions are not closed. Log: `Failed to reload the users configuration: …` | B-074 |
| identities | `--identities` (server, `--extended`) | watched | the same, and a key that is gone **closes its session at once**; changed `remotes` apply to new tunnels | B-343 |
| global policy | `--vpn-policy` (server) | watched with the identities | the proxies' `@local` rules and every identity's global lists change at once, for flows opened after | B-330 |
| consumers | `--vpn-offer-consumers` (server) | watched | new logins and flows use it; a consumer that is removed or has a **new password** has its live proxy sessions ended; a rules-only change applies to new flows | B-390 |
| server TLS certificate and key | `--tls-cert`, `--tls-key` (server) | watched | **new handshakes** use the new pair; sessions already up carry on. A pair that does not match (the two files change one after the other) fails once and the next change succeeds | B-391 |
| client-certificate CA | `--tls-ca` (server) | watched | new handshakes accept what the new bundle signed. A directory is watched as a path (only its own modification time moves) | B-391 |
| client identity key | `--identity` (client, a file) | re-read at every connection attempt | a reconnect signs in with the key the file holds then. An inline key has no file | B-392 |
| client TLS files | `--tls-ca`, `--tls-cert`, `--tls-key` (client, each hop of a chain too) | re-read at every connection attempt | the next attempt uses them; a client that could not connect yet picks up a corrected file on its retry | B-392 |
| fleet file | `Fleet::load` (the admin's side, embedding crates) | watched (`Fleet::watch`) | the next map and the next ask use it; a file that does not load is reported and the last one stays. Not on a node | B-517 |
| fleet model | `Workspace::load` (the admin's side, embedding crates) | watched (`Workspace::watch`, every file of the directory, looked at each second) | the next compile uses it; a model that does not load is reported and the last one stays. Not on a node | B-523 |
| **server host key** | `--keyfile`, `--key`, `CHISEL_KEY_FILE` | **not reloaded** | a change needs a restart, see below | B-393 |
| ACME certificates | `--tls-domain` | managed by the ACME manager | renewed by it; not a file you edit | |
| CRL (planned) | `--tls-crl` (v0.5, 0006 §11.3) | will reload with the TLS files | | |

The watch is the authfile's (B-074): the file is checked every 100 ms by its resolved path,
inode, size and modification time, so in-place writes, rename-over and symlink swaps are all
seen, and a reload follows once the file has stopped changing. A client does not watch: it only
needs a file when it connects, so it compares the file with the last read before each attempt.

## Why the host key is excluded (crs-3j2z)

Clients pin the server's host key by fingerprint (`--fingerprint`, B-065). A reload that swapped
the key under running servers would make every pinned client refuse the server at its next
reconnect, with a `Host key verification failed` that no log on the server explains, and it would
do so as a side effect of a file edit rather than of a decision. A watcher cannot tell a rotation
from a truncated write or a restore from backup.

So the key is read once, at start, and **rotation is a restart**: the server logs
`Fingerprint <new>` at start, and clients are given the new fingerprint first. This keeps the
trust root explicit, which is what the pin is for. Reloading it on `SIGHUP` only, with a loud
line carrying the old and the new fingerprint, is a possible later opt-in for `--extended`
servers; a Go server takes the default action for `SIGHUP` and exits, so a handler would be an extension
(a follow-on bead, not part of this change).
