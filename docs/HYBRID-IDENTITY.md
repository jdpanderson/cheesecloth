# Hybrid identity

Status: done. This covers the move from Ed25519 node identities to
ML-DSA-65 + P-384, and the changes that let a network of 256 members carry
the larger keys.

## Why

- In December 2026, the NSA and the major browsers began moving away from
  256-bit elliptic curves. Some cryptographers think these curves are weaker
  than believed. Quantum computers would break them later.
- A node's identity was an Ed25519 key, which uses a 256-bit curve. Every
  signed command, vote, member record and soft-state entry depends on it.
- Identity keys never change. A stolen key gives that node's permissions for
  as long as the network exists.
- QUIC key exchange was already hybrid (X25519MLKEM768). This change covers
  signatures.

## Goals

- A signature stays secure while either ML-DSA-65 or P-384 is secure.
- Networks of up to 256 members, set by `MAX_MEMBERS` at compile time.
- The work and traffic of one change don't grow with the size of the agreed
  state.

Not covered:
- Post-quantum preshared keys for WireGuard. They need their own design: both
  peers must switch to a new key at the same time.
- Upgrading a network in place. Networks are made again (see
  [Compatibility](#compatibility)).

## Signatures

- **Scheme.** Composite ML-DSA-65 + ECDSA P-384, built as RFC 10073 builds
  `MLDSA65-ECDSA-P384-SHA512`. Our domain label is the RFC's context. Both
  parts come from aws-lc-rs. Private keys are stored in the RFC's form. A
  test checks keys and signatures against the RFC's test vector.
- **Sizes.** A public key is 2,049 bytes. A signature is about 3.4 KB, against
  64 bytes for Ed25519.
- **Speed.** Measured on a Ryzen 7 5700X: signing takes 153 µs and checking
  189 µs, against 14 µs and 28 µs for Ed25519. P-384 is 83% of the checking
  time.
- **Not unique.** Anyone can turn an ECDSA signature into a second valid one.
  Nothing may depend on signature bytes being unique. Replay detection
  already uses the signer and the body only.

## Keys and node IDs

- A node ID is a 32-byte BLAKE3 hash of the public key. IPv6 addresses and
  the ordering of node IDs work as before.
- Each member record holds the member's public key. To check a signature, a
  node looks up the signer's key in the agreed state.
- A joiner's key is in its signed member info, inside its join command. The
  founder's key is in the genesis command.
- A member record no longer stores its info twice (as `info` and inside
  `signed_info`). This saves one public key per member. A record must be
  encoded as Postcard encodes it, so its signature can be checked again from
  the stored record.
- A key may come from any state, even one not checked yet. Each check is for
  a node ID, and a key counts only for the node whose ID is its hash.
- The agreed state keeps the key of a removed member for `catch_up_days`,
  and a day more for clock differences. Removing an acceptor closes its
  configuration, and a node that catches up checks the transitions that
  acceptor signed. At most `max_members` such keys are kept. A removed
  member's key gives it no rights.
- A certificate is checked with the keys of the state it is about, then the
  keys of the checking node's own state. Transitions carry no state, so they
  are checked with the keys of the state being caught up to, and of the
  node's own state. A node checks a transition once, before it stores it.
  It doesn't check stored ones again: their keys may be only in a state it
  hasn't reached yet.
- Soft-state entries are checked with the keys of members. An entry from a
  node that isn't a member yet waits unchecked, and is checked when the node
  becomes a member.
- TLS uses the composite public key as the raw public key, and signs the
  handshake with a private-use signature scheme. Our TLS verifiers check it.

## Size limits

- `MAX_MEMBERS`, 256 by default, sets the message limits. A message may
  hold two states, 1 MiB of transitions and 1 MiB more (7 MiB).
- The network's `max_members`, its founder's `MAX_MEMBERS`, sets the limits
  that all nodes must agree on. The agreed state may be 10 KiB per member
  (2.5 MiB at 256), and at most `max_members` keys of removed members are
  kept. So nodes of builds with higher limits make the same states, and
  their messages fit the limits of the other nodes.
- The state machine refuses a join past the limit with a clear error.
- The genesis command records the limit. A joining node sends its own
  limit, and a member refuses the join if it's lower, before anything
  changes. A node also refuses to start with a network whose limit is over
  its own.

| Members | Agreed state | Disk, voter |
| --- | --- | --- |
| 50 | 0.3 MB | 3 MB |
| 128 | 0.7 MB | 5 MB |
| 256 | 1.5 MB, and up to 0.5 MB of removed members' keys | 10 MB |

## Scaling changes

These came first, one change each. All are useful with Ed25519 too.

**A. Soft state: sequence number first.** A node drops an entry that isn't
newer than the one it holds before it checks the signature. Members pass
entries on to the other relays, so a relay can get the same entry from almost
every member. Before, it checked every copy.

**B. Check only changed member records.** A node checks the signatures of
the member records that differ from the state it already holds. Before, it
checked every record of every state it took in.

**C. Memory per connection.** A request of up to 64 KiB is read at once. A
larger one first waits for one of two large-request slots on its connection,
and holds the slot until its answer is sent. Member connections get fewer
streams (32 two-way, 16 one-way) and a smaller window per stream (256 KiB),
so waiting streams hold little data. One-way streams carry only soft state,
so they are limited to one soft-state batch.

**D. Send steps, not whole states.** Each state records the step that made
it: the hash of the state before it, and the command. A message names a
reference state by its hash, and sends each state as the steps from the
reference state. It sends a state whole only if it doesn't know the steps.
- The receiver makes each state again from the steps, with the same replay
  that checks a step.
- A request uses the sender's state as the reference, and so does its answer.
  A fetch names the state the fetching node holds. Each node keeps its last
  32 steps to answer it.
- If a receiver doesn't hold the reference state, it says so, and the sender
  sends that state whole.
- Every consensus check runs on the rebuilt whole state, as before. A faulty
  sender can make a receiver rebuild any state, but it could always send any
  whole state. So the safety argument in
  [consensus safety](CONSENSUS-SAFETY.md) holds as it is.

**E. Fewer soft-state entries per change.** Only voters publish a new
soft-state entry when only their agreed version changed. Members fetch new
states from voters. Before, every member published after every change, and
every relay sent each entry to every member.

## Costs at 256 members

These are estimates from the code and measured signing times, for one change
with 7 voters and 3 relays. The memory estimate counts the 7 MiB message
limit of the new identity, for one connection. Most of it is answers: a
member may ask for a whole state on each of its 32 streams, and not read
the answers.

| | Before A–E | After A–E |
| --- | --- | --- |
| Proposer upload | 51 MB | about 1.5 MB |
| Relay upload | 390 MB | about 10 MB |
| CPU per relay | 8.5 s | under 0.1 s |
| Memory, worst case from one faulty member | 1 GiB | about 160 MiB |

## Compatibility

- Node IDs changed, so a network must be made again with the new release.
  The ALPN is now `cheesecloth/3`, and every domain label changed, so old and
  new nodes don't talk.

## Open questions

- WireGuard preshared keys: how both peers switch keys at the same time.
- Changing a node's identity key without leaving the network. Not planned.
