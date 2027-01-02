# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1] - 2027-01-02

### Fixed

- A node behind the same router as another node could get the traffic meant
  for that node, so joins and connections failed. Nodes now ask the router
  for random external ports, not the local ports, and keep them after a
  restart. Create new invites after the upgrade, because a node's external
  ports change.
- A node no longer goes back to an older state when it learns a newer one
  during a change (`pnyx` 0.2.2).

## [0.8.0] - 2027-01-01

### Added

- Messages between apps on different members, over the control plane. The
  local API has `message_send`, `message_reply` and `message_receive`, and
  the CLI has `cheesecloth message`. Messages have limits on size, number
  and rate. Relays can read the messages they pass on. See
  [LOCAL-API.md](docs/LOCAL-API.md#messages-between-apps).

## [0.7.0] - 2026-12-31

This version was not published. 0.8.0 has its changes.

### Added

- Each GitHub release has `THIRD-PARTY-NOTICES.md` next to the binaries.
  The file in the repository is now updated once per release, not with
  each dependency change.

### Changed

- QUIC connections between nodes use hybrid P-384 and ML-KEM-1024 key
  exchange (SecP384r1MLKEM1024) instead of X25519MLKEM768, and accept no
  other. Traffic recorded now stays private while either P-384 or
  ML-KEM-1024 holds. Like node identities, key exchange no longer uses a
  256-bit curve. Nodes of 0.6.0 can't connect to nodes of this release:
  upgrade all nodes of a network at the same time.
- Dependency updates, including `tokio` 1.55.1 and `rustix` 1.1.7.

### Removed

- Checks for files and daemons of older releases. A node no longer names a
  key file from before 0.6.0 as such; it says only that the key is bad. The
  `cheesecloth` command no longer names a daemon of 0.4.0 or older as
  older; it says that the answer is invalid (`invalid_response`).

## [0.6.0] - 2026-12-14

### Changed

- Node identities are ML-DSA-65 and ECDSA P-384 keys instead of Ed25519
  keys. A signature is valid only if both parts are, so it stays secure
  while either scheme is, including against quantum computers. A node ID is
  now a hash of the public key. Networks can't be upgraded in place: make
  the network again with this release. A node that finds a key from an
  older release says so at start. The control protocol is `cheesecloth/3`.
- A network has at most `MAX_MEMBERS` members, 256 by default, set when
  building. The message limits follow from it. The network records its
  founder's limit, and the size of the agreed state follows from that. A
  join past the limit is refused (`network_full`), and so is a join from a
  build with a lower limit (`unsupported_network`). `config get` shows the
  limit as `max_members`.
- A command counts as a replay when its signer and body match a recent
  command, whatever its signature. Before, the same command with a second
  valid signature was applied again. Anyone can make a second valid ECDSA
  signature, so the new keys need this.
- QUIC connections between nodes use hybrid post-quantum key exchange
  (X25519MLKEM768). Traffic recorded now stays private if X25519 is broken
  later, by a quantum computer or by a new classical attack, while
  ML-KEM-768 holds.
- TLS and userspace WireGuard use the aws-lc-rs crypto library instead of
  ring. Building for Windows on Arm needs clang-cl, from the C++ Clang
  tools of Visual Studio.
- Dependency updates, including `gotatun` 0.11, `serde` 1.0.230 and
  `rustls` 0.23.49. With `gotatun` 0.11, the binary no longer contains
  `curve25519-dalek` 4, which has an advisory for its AVX-512 code
  (RUSTSEC-2026-0620). Our packages are built with stable Rust, which
  doesn't build that code, so they were not affected.
- Relays use less CPU after each change. A relay gets a new soft-state
  entry from almost every member. It now drops an entry that isn't newer
  than the one it holds before it checks the signature.
- A node checks only the member records that changed when it takes in a
  new agreed state. Before, it checked the signature of every member's
  record.
- A faulty member can make a node hold much less memory than before. A
  request over 64 KiB now waits for one of two large-request slots on its
  connection. A member may have 32 two-way and 16 one-way streams open, down
  from 100 each, and each stream holds at most 256 KiB that the node hasn't
  read. Soft-state pushes are limited to one 256 KiB batch.
- Nodes send agreed states as the steps from a state the receiver holds.
  Before, each change sent about five copies of the whole state to each
  voter, and each member fetched the whole state.
- After a change, only voters publish a new soft-state entry, and members
  fetch the new state from them. Before, every member published one, and
  every relay sent each entry to every member.

### Fixed

- A faulty member could make a relay hold any amount of memory. For a timed
  message, used for hole punching, a relay answered at once and then passed
  the message on, with no limit on how many it passed on at once and no
  time limit. It now passes on four at a time for each connection, and
  gives each 5 seconds. A relay also holds an answer over 64 KiB only with
  one of the sender's large-request slots, and refuses to pass a message
  back to its sender.
- One voter could stop every change. A proposer took a certificate in a
  voter's answer as proof when it had a quorum of the voters that the
  certificate itself named. So a voter could name itself the only voter of
  a made-up value, and the proposer then offered that value, or sent its
  certificate, in every round, where the other voters refused it. A
  proposer now counts only the voters it trusts for the configuration.
- Any member could make any node look reachable by listing a connection to
  it in its soft state. Voters that had stopped were then never replaced,
  and members that were offline could be picked as voters. A connection
  now counts only if both ends list it.
- A relay could still make a member that had stopped look reachable, since
  the member's last soft state lists the relay. Voters now pick and check
  the voters only with members they have seen alive themselves: through a
  connection, or a signed answer to a ping through a relay. Each minute, a
  voter pings the members with `vote` it has no connection to.
- A member making a change could take a present voter out of the voters by
  sending that voter's old `GiveUpAcceptor` command again. The state
  machine refused the command as a replay, but voters still left the voter
  out. A voter now counts a give-up only in the change that the state
  machine accepts it in.
- Voters accepted a change that removed a voter from the network but kept
  the same voters, so the removed member could still vote. Such a change
  must now name new voters, as honest changes already did.
- A member that never answered could use up another member's streams to a
  relay. The relay kept waiting for the answer after the sender gave up on
  it. A node now stops serving a request when the sender stops waiting for
  the answer.
- A change could take several seconds longer while a voter was offline.
  When two nodes made changes at the same time, the one that lost the round
  waited for the offline voter to answer before it tried again. A change now
  asks only the voters that this node sees as present.

## [0.5.1] - 2026-11-14

### Changed

- The daemon's other work no longer waits for WireGuard. Bringing the
  interface up, removing it and configuring peers now run on their own
  threads. Before, on a host with one CPU, the whole daemon stopped while
  the interface came up or went down, which can take seconds with userspace
  WireGuard.
- A node answers a request for the agreed state without waiting for a disk
  write in progress.
- An error that one node sends to another now includes its causes.
- A bad `identity.key` file is reported with its path, as a bad
  `wireguard.key` file already was.
- Dependency updates, including `rtnetlink` 0.24, `gotatun` 0.10.3 and
  `tun-rs` 2.8.18.

## [0.5.0] - 2026-10-24

### Changed
- Documentation updates
- Minor icon adjustments

## [0.5.0-beta.7] - 2026-10-24

### Changed

- Added an icon for the windows .exe file
- Minor cargo updates, because why not?
- Added debug logging for a spurious test case

## [0.5.0-beta.6] - 2026-10-23

### Changed

- A change, such as `invite` or `remove`, is refused at once with
  `no_quorum` while fewer than a quorum of the voters are reachable. Before,
  it waited 15 seconds and then failed with the same code. In the same case,
  `leave` stops at once at the hand-over of the agreed state, instead of
  after 30 seconds.
- A member becomes a voter only once it is reachable. Before, a member that
  was not connected could be added, such as one whose join was just
  approved but which had not learned it yet. Until it started, the cluster
  could survive one fewer failure. When the members that could take a
  voter's role are not reachable, the change is refused with `no_quorum`
  ("try again when more members are connected") instead of
  `no_replacement`.

### Fixed

- A change that started while another change on the same node had just
  replaced the voters could fail. It failed at once with "the change lacks a
  valid acceptance certificate", or after 15 seconds with "untrusted
  verification configuration". A change now starts from the state this node
  has learned.

## [0.5.0-beta.5] - 2026-10-22

### Fixed

- On Windows, the daemon starts after it stopped while in a cluster. Windows
  keeps the name of a removed Wintun adapter, so the daemon took the adapter
  it had closed for one still present. Stopping then failed, and each start
  after failed with "interface cheesecloth0 still exists; another program
  may own it", even after a restart. The daemon now ignores an adapter that
  is not present.

## [0.5.0-beta.4] - 2026-10-22

### Fixed

- On Windows, the CLI and the tray app work without elevation. 0.5.0-beta.3
  found the pipe, but then failed with "Access is denied": to check who
  serves the pipe, the CLI opened the daemon's process, which a client that
  is not elevated may not do when the daemon runs as SYSTEM. The CLI now
  checks the pipe's owner, which it can read from its own handle. An
  elevated daemon makes Administrators the owner, so other administrators
  still trust it.

## [0.5.0-beta.3] - 2026-10-21

### Fixed

- On Windows, the CLI and the tray app work without elevation. To find the
  daemon's pipe, the CLI opened the state directory, which only SYSTEM and
  elevated administrators may do, so it failed with "Access is denied". The
  pipe name now comes from the directory's full path, without opening it.
  Another spelling of the same directory, such as through a junction, now
  names another pipe; use the same path as the daemon, or `--socket`.

## [0.5.0-beta.2] - 2026-10-21

### Fixed

- On Windows, `cheesecloth.exe` no longer needs the Visual C++
  Redistributable. Without it, the binary did not load: the service did not
  start, and the tray app's commands failed.

## [0.5.0-beta.1] - 2026-10-15

### Added

- Member permissions, for machines that should use the mesh without every
  role, such as a friend's, or a public server that routes and votes but
  doesn't manage. Each member has three, set by its invite:
  - `admin`: invite, remove others, change settings, approve and reject.
  - `vote`: be an acceptor, and take joins to the cluster.
  - `relay`: relay for others, and report WireGuard endpoints that others
    trust.

  `invite` gives all three, and `--no-admin`, `--no-vote` and `--no-relay`
  take them away. The local API is fail-safe: an `invite` request gives only
  the permissions it sets to true, and refuses an unknown one. Every member
  has full mesh access and can leave. A member's permissions never change.
  The last admin and the last voter may leave; DESIGN.md says what still
  works then. `status`, `peers` and
  `pending` show the permissions, and the local API has the error code
  `missing_permission`.

### Changed

- The agreed state has a new format. This release can't read the state of
  older releases, and can't work in a cluster with them: rebuild existing
  clusters. A node with old state stops at start, and says which files to
  delete.

### Removed

- The move of `acceptor.bin`, the state file of 0.1.0, to the newer files.
  The new state format can't read it.

### Fixed

- `config set ipv6_prefix` says the prefix is fixed, as it does for
  `ipv4_range`, instead of "unknown setting".
- When the CLI can't work out the local API address, its error names the
  state directory it looked in.
- A node that joins again with the same identity takes its old soft state
  entry into account, so its new entries aren't ignored for having a lower
  sequence number.

## [0.5.0-beta.0] - 2026-10-13

### Added

- A `hello` request in the local API. It answers the API version and the
  daemon's release. The CLI sends it first, and stops with a clear error if
  the daemon serves another API version.
- On Unix, members of the API group may use the local API without root:
  every command but `stop`. Set it with `daemon --api-group`; it is `admin`
  on macOS, and none elsewhere. Others are refused with a message.
- On Windows, administrators may use the local API without elevation: every
  command but `stop`. Other users are refused with a message.
- `docs/LOCAL-API.md`: the local API protocol, its access rules and its
  versions, for the desktop apps. Tests check that its examples match what
  the daemon reads and writes.
- Error codes. A local API error is `{"err": {"code": ..., "message":
  ...}}`: programs choose what to do from `code`, and show `message` to
  people. `docs/LOCAL-API.md` lists the codes. The CLI reports the same
  codes: `error[<code>]: <message>` on stderr, or with `--json` a document
  `{"error": {"code": ..., "message": ...}}` on stdout, also for a bad command
  line.
- In `peers`, `path_state` is a code (`up`, `stale`, `no_path` and so on),
  `path_detail` is the text for people, and `retry_in_secs` says when a
  failed path is tried again.

### Changed

- On Unix the local API socket is `0666` and the state directory `0711`:
  the daemon decides what each client may do from its peer credentials. The
  keys and state files stay `0600`.
- On Windows interactive users may open the local API pipe, to read and
  write data only; the daemon decides what each may do from the client's
  token. The CLI opens the pipe without asking for `GENERIC_WRITE`.
- A member that refuses a join tells the joiner why with a typed reason, so
  `join` fails with a code such as `invite_unknown`. This changes the join
  messages between nodes: a refusal between this release and 0.4.0 or older
  is misread, so join through a member of the same release.
- In the local API, `remove`, `approve`, `reject` and `config_set` answer
  `{"outcome": "...", ...}` in snake case, as `leave` does, and a setting
  proposal in `pending` has `setting: {"key": ..., "value": ...}` in place of
  debugging text.

## [0.4.0] - 2026-10-11

### Changed

- The macOS installers moved to
  [cheesecloth-macos](https://github.com/jdpanderson/cheesecloth-macos).
  Releases here no longer attach them; they attach the macOS binaries.
- The Debian and Arch packages, and the Arch package signing, moved to
  [cheesecloth-linux](https://github.com/jdpanderson/cheesecloth-linux).
  Releases here no longer attach them; they attach the Linux binaries.

### Added

- Releases attach a plain binary for each target: Linux x86-64 and arm64,
  macOS arm64 and x86-64, Windows x64 and arm64. `SHA256SUMS` covers them.
  The Linux binaries need glibc 2.39 or newer.
- The Windows local API: a named pipe named after the state directory, open
  to SYSTEM, Administrators and the daemon's user only. The CLI checks who
  serves the pipe. `--socket` takes a full pipe name (`\\.\pipe\...`).
- On Windows the state directory, keys and state files allow only SYSTEM,
  Administrators and the daemon's user.
- On Windows the daemon stops cleanly on Ctrl-C or Ctrl-Break.
- A Windows CI job that runs the lints and tests, on x64 and arm64.
- The daemon runs as a Windows service. A stop or pre-shutdown request from
  the service manager shuts it down cleanly, as SIGTERM does on Unix.
- The Windows service logs to the Event Log, source `cheesecloth`, with
  error, warning and information levels. A console daemon still logs to
  stdout.
- `docs/WINDOWS.md`: setting up and running the service, logs, and the
  Windows weak points, which moved there from DESIGN.md.

### Fixed

- A key or state file written after a failed write no longer keeps the
  permissions of the temporary file that the failed write left.
- A `cheesecloth stop` sent while the daemon is already shutting down waits
  for the shutdown and gets its answer, in place of "can't reach the
  cheesecloth daemon". Other requests that shutdown cuts off get "the daemon
  is shutting down".

## [0.3.0] - 2026-10-09

### Changed

- Building needs Rust 1.95 or later, which GotaTun requires.
- WireGuard no longer uses the defguard libraries. Kernel WireGuard on Linux
  is configured over netlink directly. Userspace WireGuard is
  [GotaTun](https://github.com/mullvad/gotatun) running inside the daemon on
  every OS, so no `wireguard-go`, `boringtun` or `wg` program is needed.
- Userspace WireGuard changes a peer in place. It no longer removes and adds
  the peer, which reset its session.
- On FreeBSD the daemon uses userspace WireGuard; it no longer drives the
  kernel's `if_wg`.
- When an earlier run left a kernel WireGuard interface with the configured
  name, the daemon replaces it in place of reusing it. It refuses to touch
  an interface with that name that is not WireGuard.

### Added

- Windows userspace WireGuard, on a Wintun adapter. `wintun.dll` must be in
  the same directory as the executable.
- The packages include `THIRD-PARTY-NOTICES.md`: the licenses of the crates
  built into the binary, and where to get their source code. GotaTun is under
  MPL-2.0, and its older code under BoringTun's BSD-3-Clause license.

## [0.2.1] - 2026-10-08

### Fixed

- A node could fail to learn an agreed state with "this node's acceptor
  ignored the agreed state". This happened when an earlier attempt to learn
  the same state was stopped after it was saved, for example by a timeout
  during a slow disk sync. The node now takes in the saved state.

## [0.2.0] - 2026-10-08

### Changed

- The CASPaxos engine moved out of this repository, to the
  [pnyx](https://crates.io/crates/pnyx) crate.
- The acceptor state is now kept in two files with a checksum,
  `acceptor.0` and `acceptor.1`, in place of `acceptor.bin`. The daemon moves
  an existing `acceptor.bin` to the new files when it starts.
- An older version can't read the new files: after a downgrade, it reports
  that there is no cluster state. Putting back an old copy of `acceptor.bin`
  is not safe, because the acceptor would forget promises it made since. To
  downgrade a node, have it leave the cluster first, and join again after.
- If an agreed state can't be saved by this node's acceptor, learning it now
  fails, so the node never reports a state that isn't on disk.

### Fixed

- When a change can't be agreed, the error now gives the cause of each
  failed request to an acceptor, not only its outer message.
- Requests that arrived while the daemon was starting were refused with
  "not ready". The control plane now accepts connections only once it can
  answer them.
- The Debian package has the right version. The 0.1.0 package was labelled
  0.0.0.

## [0.1.0] - 2026-10-07

Initial Release

### Added

- First release: a peer-to-peer WireGuard mesh with membership agreed through
  authenticated CASPaxos, relays for control messages, and packages for
  macOS, Debian 13 and Arch Linux.
