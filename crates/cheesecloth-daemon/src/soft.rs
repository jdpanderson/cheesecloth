//! Soft state: fast-changing facts that don't go through consensus
//! (addresses, connections, WireGuard endpoints seen by each kernel), and the
//! version of the agreed state each node holds.
//!
//! Every node signs its own entry and publishes it only when it changes. A node
//! that learns a newer entry passes just that entry on to its other
//! connections, so changes spread through the relays. The whole table is sent
//! only when a connection comes up, so a new or reconnected node catches up.
//! Signatures mean no node can forge another's entry.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use cheesecloth_core::{
    Domain, NodeId, Signed,
    state::{ClusterState, Member},
    verify,
};
use rand::{Rng, seq::IndexedRandom};
use serde::{Deserialize, Serialize};

use crate::node::LocalFacts;

/// Entries from nodes that aren't members yet (as far as this node knows) are
/// kept aside, up to this many, and retried when the membership changes.
const MAX_PARKED: usize = 256;
const MAX_ENTRY_BYTES: usize = 128 << 10;
const MAX_ADDRESSES: usize = 32;
const MAX_PEERS: usize = 1024;
pub(crate) const MAX_BATCH_BYTES: usize = cheesecloth_net::MAX_STATE_PAYLOAD;
pub(crate) const JOIN_SEED_BYTES: usize = 64 << 10;

/// A WireGuard peer endpoint that this node's kernel recently handshook with.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Observed {
    pub node: NodeId,
    pub endpoint: SocketAddr,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftState {
    pub node: NodeId,
    /// Publication time (ms); newer entries replace older ones.
    pub seq: u64,
    /// Confirmed publicly reachable.
    pub public: bool,
    /// Currently accepting control-plane forwarding requests.
    pub relay: bool,
    /// Public only through a router port mapping: the node is itself behind
    /// NAT, so its kernel's view of other nodes' endpoints may be rewritten by
    /// its router and is trusted less.
    pub via_mapping: bool,
    /// The node's public IP: its own if public, else as a relay observed it.
    pub public_ip: Option<IpAddr>,
    /// Current control-plane addresses.
    pub control_addrs: Vec<SocketAddr>,
    /// WireGuard endpoints on the public internet (public nodes only).
    pub wg_public: Vec<SocketAddr>,
    /// WireGuard endpoints on the node's LANs.
    pub wg_lan: Vec<SocketAddr>,
    /// Members this node has a live control-plane connection to, sorted
    /// without repeats (see `SoftTable::live`).
    pub connected: Vec<NodeId>,
    /// WireGuard peer endpoints in this node's kernel with recent handshakes
    /// (sorted).
    pub observed: Vec<Observed>,
    /// The version of the agreed state this node holds. A node that sees a
    /// higher one fetches the state from this node. A member that isn't a
    /// voter doesn't publish when only this changed, so its version may be
    /// behind.
    pub version: u64,
}

/// Whether another member is a relay now: it may relay (see
/// `Member::may_relay`), and says it does in its soft state, or in its member
/// record until it has published soft state. Every check of another node's
/// relay role comes here; this node's own role is `LocalFacts::relay`.
pub fn relay_role(member: &Member, announced: Option<&SoftState>) -> bool {
    member.may_relay() && announced.map_or(member.info.relay, |s| s.relay)
}

impl SoftState {
    fn valid(&self) -> bool {
        fn unique<T: Ord>(items: &[T], max: usize) -> bool {
            items.len() <= max && items.iter().collect::<BTreeSet<_>>().len() == items.len()
        }
        unique(&self.control_addrs, MAX_ADDRESSES)
            && unique(&self.wg_public, MAX_ADDRESSES)
            && unique(&self.wg_lan, MAX_ADDRESSES)
            && self.connected.len() <= MAX_PEERS
            && self.connected.is_sorted_by(|a, b| a < b)
            && self.observed.len() <= MAX_PEERS
            && self
                .observed
                .iter()
                .map(|o| o.node)
                .collect::<BTreeSet<_>>()
                .len()
                == self.observed.len()
    }

    /// Apply the same bounds to our own publication. Discovery is a hint;
    /// membership and certificates remain complete in the agreed state.
    pub fn bound(&mut self) {
        fn bound<T: Ord>(items: &mut Vec<T>, max: usize) {
            items.sort();
            items.dedup();
            items.truncate(max);
        }
        bound(&mut self.control_addrs, MAX_ADDRESSES);
        bound(&mut self.wg_public, MAX_ADDRESSES);
        bound(&mut self.wg_lan, MAX_ADDRESSES);
        bound(&mut self.connected, MAX_PEERS);
        self.observed.sort();
        self.observed.dedup_by_key(|o| o.node);
        self.observed.truncate(MAX_PEERS);
    }

    /// Same content, ignoring the publication time.
    pub fn same_as(&self, other: &SoftState) -> bool {
        SoftState {
            seq: 0,
            ..self.clone()
        } == SoftState {
            seq: 0,
            ..other.clone()
        }
    }

    /// Same content, ignoring the publication time and the agreed version.
    pub fn same_apart_from_version(&self, other: &SoftState) -> bool {
        SoftState {
            version: other.version,
            ..self.clone()
        }
        .same_as(other)
    }
}

#[derive(Default)]
pub struct SoftTable {
    entries: HashMap<NodeId, (SoftState, Signed<SoftState>)>,
    parked: HashMap<NodeId, (u64, Signed<SoftState>)>,
    fetch_failures: HashMap<NodeId, (u32, Instant)>,
}

impl SoftTable {
    /// Merges an entry if it's validly signed, from a member of `agreed` and
    /// newer than ours. Returns true if it changed the table. Entries from
    /// nodes that aren't members yet are parked, unchecked (see
    /// `retry_parked`).
    ///
    /// An entry that isn't newer is dropped before its signature is checked,
    /// which costs far more than the rest. Members pass each new entry on to
    /// the other relays, so a relay can get the same entry from almost every
    /// member. Only the node and the sequence number are read from the
    /// unchecked body, to drop or park the entry.
    pub fn merge(&mut self, signed: Signed<SoftState>, agreed: &ClusterState) -> bool {
        if signed.body.len() > MAX_ENTRY_BYTES {
            return false;
        }
        let Ok(st) = postcard::from_bytes::<SoftState>(&signed.body) else {
            return false;
        };
        let key = agreed.members.get(&st.node).map(|m| &m.info.key);
        if !self.is_newer(&st, key.is_some()) || st.node != signed.signer || !st.valid() {
            return false;
        }
        let Some(key) = key else {
            // Only a member's key is known, so the entry is checked when its
            // node becomes a member (see `retry_parked`). An entry that fails
            // then is dropped, and the node's next entry replaces it.
            if self.parked.len() < MAX_PARKED || self.parked.contains_key(&st.node) {
                self.parked.insert(st.node, (st.seq, signed));
            }
            return false;
        };
        if verify(
            &signed.signer,
            key,
            Domain::SoftState,
            &signed.body,
            &signed.sig,
        )
        .is_err()
        {
            return false;
        }
        self.parked.remove(&st.node);
        self.entries.insert(st.node, (st, signed));
        true
    }

    /// Whether `st` is newer than the entry held for its node: the merged
    /// one, and for a node that isn't a `member`, the parked one.
    fn is_newer(&self, st: &SoftState, member: bool) -> bool {
        let merged = self.entries.get(&st.node).map(|(s, _)| s.seq);
        let parked = self
            .parked
            .get(&st.node)
            .filter(|_| !member)
            .map(|(seq, _)| *seq);
        merged.max(parked).is_none_or(|held| held < st.seq)
    }

    /// Merges parked entries whose nodes have since become members. Returns the
    /// entries that were merged.
    pub fn retry_parked(&mut self, agreed: &ClusterState) -> Vec<Signed<SoftState>> {
        let ready: Vec<NodeId> = self
            .parked
            .keys()
            .filter(|n| agreed.is_member(n))
            .copied()
            .collect();
        let mut merged = Vec::new();
        for n in ready {
            if let Some((_, signed)) = self.parked.remove(&n)
                && self.merge(signed.clone(), agreed)
            {
                merged.push(signed);
            }
        }
        merged
    }

    pub fn get(&self, node: &NodeId) -> Option<&SoftState> {
        self.entries.get(node).map(|(s, _)| s)
    }

    pub fn all(&self) -> impl Iterator<Item = &SoftState> {
        self.entries.values().map(|(s, _)| s)
    }

    /// The nodes known to be alive, seen from `me`, which is connected to
    /// `direct`: the nodes reached from `me` by following connections, first
    /// its own, then those listed by nodes already reached.
    ///
    /// A connection that another node lists counts only if the node at the
    /// other end lists it too. Otherwise any member could make any node look
    /// alive by listing it.
    ///
    /// A live node's entry is current: it publishes again soon after a
    /// connection comes or goes. A node that stopped keeps its last entry,
    /// but once its connections time out no live node lists it, so no live
    /// node leads to it.
    ///
    /// A node that keeps listing a stopped node it was connected to still
    /// makes it look alive, because the stopped node's last entry lists it
    /// too. So this is only a hint.
    pub fn live(&self, me: NodeId, direct: impl IntoIterator<Item = NodeId>) -> BTreeSet<NodeId> {
        let mut live = BTreeSet::from([me]);
        let mut todo: Vec<NodeId> = direct.into_iter().collect();
        while let Some(n) = todo.pop() {
            if live.insert(n)
                && let Some(s) = self.get(&n)
            {
                let both_ends = |m: &NodeId| {
                    self.get(m)
                        .is_some_and(|e| e.connected.binary_search(&n).is_ok())
                };
                todo.extend(s.connected.iter().filter(|m| both_ends(m)).copied());
            }
        }
        live
    }

    /// A node to fetch the agreed state from, with the version it holds: one
    /// of the `live` nodes with the highest version above `ours`, chosen at
    /// random. Failed or unhelpful sources are temporarily excluded, allowing
    /// a lower advertised version to supply useful verified progress.
    pub fn fetch_source(
        &self,
        live: &BTreeSet<NodeId>,
        ours: u64,
        rng: &mut impl Rng,
    ) -> Option<(NodeId, u64)> {
        self.fetch_source_at(live, ours, rng, Instant::now())
    }

    fn fetch_source_at(
        &self,
        live: &BTreeSet<NodeId>,
        ours: u64,
        rng: &mut impl Rng,
        now: Instant,
    ) -> Option<(NodeId, u64)> {
        let newer: Vec<&SoftState> = self
            .all()
            .filter(|s| s.version > ours && live.contains(&s.node))
            .filter(|s| {
                self.fetch_failures
                    .get(&s.node)
                    .is_none_or(|(_, retry)| *retry <= now)
            })
            .collect();
        let best = newer.iter().map(|s| s.version).max()?;
        let at_best: Vec<NodeId> = newer
            .iter()
            .filter(|s| s.version == best)
            .map(|s| s.node)
            .collect();
        at_best.choose(rng).map(|n| (*n, best))
    }

    pub fn fetched(&mut self, node: NodeId, progress: bool, now: Instant) {
        if progress {
            self.fetch_failures.remove(&node);
        } else if self.entries.contains_key(&node) {
            let failures = self
                .fetch_failures
                .get(&node)
                .map_or(1, |(n, _)| n.saturating_add(1));
            let delay = Duration::from_secs((2u64.saturating_pow(failures.min(8))).min(300));
            self.fetch_failures.insert(node, (failures, now + delay));
        }
    }

    /// Every signed entry, for a new connection.
    pub fn signed(&self) -> Vec<Signed<SoftState>> {
        self.entries.values().map(|(_, s)| s.clone()).collect()
    }

    /// A small discovery seed for admission. The admitting member and relays
    /// come first; the rest arrives through normal batched synchronization.
    pub fn seed(&self, me: NodeId, members: &BTreeMap<NodeId, Member>) -> Vec<Signed<SoftState>> {
        let relay = |s: &SoftState| members.get(&s.node).is_some_and(|m| relay_role(m, Some(s)));
        let mut entries: Vec<_> = self.entries.values().collect();
        entries.sort_by_key(|(s, _)| (s.node != me, !relay(s), s.node));
        let mut seed = Batch::new(JOIN_SEED_BYTES);
        entries
            .into_iter()
            .filter(|(_, signed)| seed.add(signed))
            .map(|(_, signed)| signed.clone())
            .collect()
    }

    /// Drops the entries of nodes that are no longer members.
    pub fn prune(&mut self, is_member: impl Fn(&NodeId) -> bool) {
        self.entries.retain(|n, _| is_member(n));
        self.fetch_failures.retain(|n, _| is_member(n));
    }

    /// The entries whose observations of endpoints are trusted: those of
    /// public members that may relay (see `Member::may_relay`).
    fn reporters<'a>(
        &'a self,
        members: &'a BTreeMap<NodeId, Member>,
    ) -> impl Iterator<Item = &'a SoftState> {
        self.all()
            .filter(|s| s.public && members.get(&s.node).is_some_and(Member::may_relay))
    }

    /// Each member's endpoint as observed by a public node: a relay's kernel
    /// sees the NAT mapping of the member's WireGuard port. The best
    /// observation of every member, by `observation_rank`, in one pass. A
    /// node's observation of itself doesn't count.
    pub fn observations(&self, members: &BTreeMap<NodeId, Member>) -> HashMap<NodeId, SocketAddr> {
        // Only index current members, even if a peer advertises observations
        // of unrelated IDs. Temporary storage remains proportional to members.
        let mut best: HashMap<_, Option<((bool, u64), SocketAddr)>> =
            members.keys().map(|id| (*id, None)).collect();
        for s in self.reporters(members) {
            for o in s.observed.iter().filter(|o| o.node != s.node) {
                let Some(entry) = best.get_mut(&o.node) else {
                    continue;
                };
                let rank = observation_rank(s);
                // Among equals, the last one seen wins.
                if entry.is_none_or(|(old, _)| rank >= old) {
                    *entry = Some((rank, o.endpoint));
                }
            }
        }
        best.into_iter()
            .filter_map(|(node, observation)| observation.map(|(_, endpoint)| (node, endpoint)))
            .collect()
    }
}

/// How much an observation by the node that published `reporter` is worth:
/// nodes with a public address of their own are preferred over nodes that
/// are public only through a port mapping; among equals, the most recently
/// published observation wins.
fn observation_rank(reporter: &SoftState) -> (bool, u64) {
    (!reporter.via_mapping, reporter.seq)
}

/// A node's public IP. For this node, `own` is its facts: its own address
/// if it's public. Otherwise, from `announced`, the node's soft state, and
/// `observed`, the best observation of its WireGuard endpoint by a public
/// node (see `SoftTable::observations`): the IP it announces if it's
/// public; else the observation, which is fresh; else the IP it announces,
/// which is an older observation it published itself.
pub fn public_ip(
    own: Option<&LocalFacts>,
    announced: Option<&SoftState>,
    observed: Option<SocketAddr>,
) -> Option<IpAddr> {
    if let Some(f) = own
        && f.public
    {
        return f.public_ip;
    }
    match announced {
        Some(s) if s.public => s.public_ip,
        s => observed.map(|e| e.ip()).or(s.and_then(|s| s.public_ip)),
    }
}

/// The size of a message that carries a vector of entries, against a limit:
/// postcard's length prefix, then the encoded entries.
struct Batch {
    bytes: usize,
    max: usize,
}

impl Batch {
    /// The most bytes postcard's length prefix of a vector takes.
    const PREFIX: usize = 10;

    fn new(max: usize) -> Batch {
        Batch {
            bytes: Self::PREFIX,
            max,
        }
    }

    /// Counts `entry` in, if it fits. Returns whether it did.
    fn add(&mut self, entry: &Signed<SoftState>) -> bool {
        let size = postcard::to_stdvec(entry).expect("serializable").len();
        if self.bytes + size > self.max {
            return false;
        }
        self.bytes += size;
        true
    }
}

/// Splits `entries` into messages of at most `MAX_BATCH_BYTES`. Each input
/// has already passed the per-entry budget at merge or local publication.
pub fn batches<'a>(entries: impl IntoIterator<Item = &'a Signed<SoftState>>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut batch = Vec::new();
    let mut size = Batch::new(MAX_BATCH_BYTES);
    for entry in entries {
        if !size.add(entry) {
            out.push(postcard::to_stdvec(&batch).expect("serializable"));
            batch.clear();
            size = Batch::new(MAX_BATCH_BYTES);
            assert!(size.add(entry), "unbounded soft entry");
        }
        batch.push(entry);
    }
    if !batch.is_empty() {
        out.push(postcard::to_stdvec(&batch).expect("serializable"));
    }
    out
}

#[cfg(test)]
mod tests;
