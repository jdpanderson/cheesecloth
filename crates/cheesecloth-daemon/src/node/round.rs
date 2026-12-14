//! Authenticated CASPaxos rounds. A prepare quorum justifies a candidate;
//! a durable verification quorum prevents proposer equivocation at a ballot.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use cheesecloth_core::{ClusterId, Domain, NodeId, Signed, state::ClusterState};
use futures_util::StreamExt;
use pnyx::{Ballot, Config, Reply, Request, Transport};
use serde::{Deserialize, Serialize};
use tracing::debug;

use super::{
    Agreed, Chosen, Node,
    proof::{Certificate, Header, Keys, Proven, Trust},
    steps::{Decoder, Held, WireState},
};
use crate::proto::{PaxosAnswer, svc};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Promise {
    pub cluster: ClusterId,
    pub config: u64,
    pub ballot: Ballot<NodeId>,
    pub accepted: Option<Certificate>,
}

/// A CASPaxos request, with its proof and the state it builds on. On the
/// wire, `V` is a `WireState`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireRequest<V = ClusterState> {
    pub request: Request<NodeId, V>,
    pub proof: Option<Certificate>,
    pub base: Option<Proven<V>>,
}

/// A request to verify a round's candidate. On the wire, `V` is a
/// `WireState`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Verification<V = ClusterState> {
    pub ballot: Ballot<NodeId>,
    pub value: pnyx::Agreed<NodeId, V>,
    pub promises: Vec<Signed<Promise>>,
    pub base: Option<Proven<V>>,
}

/// Check every assertion before selecting the highest accepted ballot. A lone
/// faulty acceptor cannot invent an accepted value or a higher accepted ballot.
/// The acceptors' keys come from `keys`.
pub(super) fn promises(
    cluster: ClusterId,
    config: &Config<NodeId>,
    ballot: &Ballot<NodeId>,
    evidence: &[Signed<Promise>],
    keys: Keys<'_>,
) -> Result<Option<Certificate>> {
    ensure!(
        evidence.len() <= config.acceptors.len(),
        "too many promises"
    );
    let mut seen = BTreeSet::new();
    let mut highest: Option<Certificate> = None;
    for signed in evidence {
        ensure!(
            config.acceptors.contains(&signed.signer) && seen.insert(signed.signer),
            "duplicate or foreign promise"
        );
        let key = keys
            .get(&signed.signer)
            .context("a promise by an acceptor whose key is unknown")?;
        let p = signed.open(Domain::Promise, key)?;
        ensure!(
            p.cluster == cluster && p.config == config.number && p.ballot == *ballot,
            "promise is for another round"
        );
        if let Some(c) = p.accepted {
            ensure!(
                c.header.cluster_id == cluster && c.ballot <= *ballot,
                "invalid accepted ballot or cluster"
            );
            c.check_config(config, c.verified, keys)?;
            if let Some(h) = &highest {
                ensure!(
                    h.ballot != c.ballot || h.header == c.header,
                    "conflicting values at one ballot"
                );
            }
            if highest.as_ref().is_none_or(|h| h.ballot < c.ballot) {
                highest = Some(c);
            }
        }
    }
    ensure!(seen.len() >= config.quorum(), "insufficient prepare quorum");
    Ok(highest)
}

impl Node {
    /// Answers a CASPaxos request whose states are sent as steps from
    /// `held`. The states in the answer are steps from `held` too.
    pub(super) async fn handle_wire(
        &self,
        from: NodeId,
        held: &Held<'_>,
        wire: WireRequest<WireState>,
    ) -> Result<PaxosAnswer<WireState>> {
        let decoder = held.decoder();
        let request = decoder.request(wire.request)?;
        if let Some(base) = wire.base {
            let base = decoder.proven(base)?;
            self.learn(base.chosen, base.cert, base.transitions).await?;
        }
        let answer = self.handle_paxos_proven(from, request, wire.proof).await?;
        Ok(held.encoder(&self.steps).paxos_answer(answer))
    }

    pub(super) async fn verify_round(&self, from: NodeId, v: Verification) -> Result<Certificate> {
        check_ballot_owner(from, &v.ballot, "verification")?;
        // Investigation: where an endorsement spends its time.
        let started = std::time::Instant::now();
        if let Some(base) = &v.base {
            // Checked here even if `learn` then ignores it as already known.
            let held = self.learned();
            let states = [base.chosen.state(), held.chosen.state()];
            let mut trusted = self.trusted();
            trusted.follow_all(self.cluster_id, &base.transitions, Keys(&states))?;
            base.cert
                .check_proves(
                    self.cluster_id,
                    &base.chosen,
                    Trust::Sets(&trusted),
                    Some(held.chosen.state()),
                )
                .context("checking the predecessor's proof")?;
            self.learn(
                base.chosen.clone(),
                base.cert.clone(),
                base.transitions.clone(),
            )
            .await?;
        }
        let base_learned = started.elapsed();
        let mut a = self.acceptor.clone().lock_owned().await;
        let locked = started.elapsed();
        let learned = a
            .acceptor()
            .learned()
            .ok_or_else(|| anyhow::anyhow!("no trusted state"))?;
        let config = config_for(&learned.value, v.value.config.number);
        ensure!(
            v.value.config == *config && config.acceptors.contains(&self.me),
            "untrusted verification configuration"
        );
        ensure!(
            v.value.value.cluster_id == Some(self.cluster_id),
            "foreign state"
        );
        // The acceptors of `config` are members of this node's state, or of
        // the value, if they were made acceptors since.
        let states = [&learned.value.value, &v.value.value];
        let highest = promises(
            self.cluster_id,
            config,
            &v.ballot,
            &v.promises,
            Keys(&states),
        )?;
        let header = Header::of(self.cluster_id, &v.value);
        let write_back = highest.as_ref().is_some_and(|c| c.header == header);
        if !write_back {
            let base = v
                .base
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("a new value requires a certified predecessor"))?;
            let b = &base.chosen.value;
            if let Some(h) = highest {
                ensure!(
                    h.header == Header::of(self.cluster_id, b),
                    "candidate ignores highest accepted value"
                );
            } else {
                // An empty new configuration may only start from its certified
                // opening. In configuration zero, genesis is already accepted.
                ensure!(
                    base.chosen.ballot.is_none() && base.cert.header.next.as_ref() == Some(config),
                    "empty round without certified opening"
                );
            }
            ensure!(
                b.config == v.value.config
                    && b.next.is_none()
                    && b.version.checked_add(1) == Some(v.value.version),
                "invalid successor"
            );
            b.value.check_step(
                &v.value.value,
                cheesecloth_core::now_ms() + crate::clock::MAX_SKEW.as_millis() as u64,
            )?;
            super::acceptors::check_policy(b, &v.value.value).map_err(anyhow::Error::msg)?;
            super::consensus::check_size(&b.value, &v.value.value)?;
            if let Some(next) = &v.value.next {
                super::acceptors::check_set(next, b, &v.value.value).map_err(anyhow::Error::msg)?;
                self.check_reconfiguration(b, &v.value, &self.present())?;
            } else {
                // A change that removes a voter closes its configuration and
                // names new voters, as `Node::change_to` does. Otherwise the
                // removed member would still vote.
                ensure!(
                    v.value
                        .config
                        .acceptors
                        .iter()
                        .all(|a| v.value.value.is_member(a)),
                    "the change removes a voter without closing its configuration"
                );
            }
        }
        let identity = self.identity.clone();
        let checked = started.elapsed();
        let (cert, [queued, endorse, sign]) = self
            .lifetime
            .blocking(move || {
                let queued = started.elapsed();
                let t = std::time::Instant::now();
                a.endorse(v.ballot.clone(), v.value)?;
                let endorse = t.elapsed();
                let t = std::time::Instant::now();
                let cert = Certificate::sign_verified(&identity, header, v.ballot);
                anyhow::Ok((cert, [queued, endorse, t.elapsed()]))
            })
            .await??;
        // `endorse` is pnyx's step, with the save and its disk sync.
        debug!(
            from = %from.short(),
            base = ?base_learned,
            lock = ?locked - base_learned,
            check = ?checked - locked,
            queue = ?queued.saturating_sub(checked),
            endorse = ?endorse,
            sign = ?sign,
            total = ?started.elapsed(),
            "endorsement step"
        );
        Ok(cert)
    }
}

/// Refuses a `what` (a request, a notice, ...) from `from` about a ballot
/// of another node: no member may use another member's ballots.
pub(super) fn check_ballot_owner(from: NodeId, ballot: &Ballot<NodeId>, what: &str) -> Result<()> {
    ensure!(
        ballot.node == from,
        "{what} from {} uses another node's ballot",
        from.short()
    );
    Ok(())
}

/// The configuration of `learned`, this node's latest state, that a value
/// in configuration `number` is checked against: its own if that's the
/// same configuration, else the active one, which a value in the next
/// configuration opens.
pub(super) fn config_for(learned: &Agreed, number: u64) -> &Config<NodeId> {
    if number == learned.config.number {
        &learned.config
    } else {
        learned.active_config()
    }
}

struct Evidence {
    cert: Certificate,
    complete: bool,
}

#[derive(Default)]
struct Collected {
    shares: BTreeMap<(Header, Ballot<NodeId>, bool), Evidence>,
    values: BTreeMap<Header, Agreed>,
    promises: BTreeMap<(u64, Ballot<NodeId>), BTreeMap<NodeId, Signed<Promise>>>,
}

impl Collected {
    /// The complete transitions collected so far.
    fn transitions(&self) -> Vec<Certificate> {
        self.shares
            .values()
            .filter(|e| e.complete && e.cert.is_transition())
            .map(|e| e.cert.clone())
            .collect()
    }
}

/// A round's verification: the candidate's header, and the certificate or
/// why there is none (see `Acceptors::verification`).
type Verified = (Header, Result<Certificate, String>);

pub(super) struct Acceptors<'a> {
    node: &'a Node,
    collected: parking_lot::Mutex<Collected>,
    /// Each round's verification, by configuration and ballot.
    verified: tokio::sync::Mutex<BTreeMap<(u64, Ballot<NodeId>), Verified>>,
}

impl<'a> Acceptors<'a> {
    pub fn new(node: &'a Node) -> Self {
        let this = Self {
            node,
            collected: parking_lot::Mutex::default(),
            verified: tokio::sync::Mutex::default(),
        };
        this.record_agreed();
        this
    }

    /// Fails at once if acceptor `to` isn't present (see `Node::live`), so
    /// that a round doesn't ask it. Such an acceptor is usually gone, and a
    /// request to it would only wait for its timeout. When another proposer
    /// has taken the round at the other acceptors, this round would wait
    /// for that timeout before it starts again.
    fn require_present(&self, to: &NodeId) -> Result<()> {
        ensure!(
            self.node.live().contains(to),
            "{} isn't present: no live node is connected to it",
            to.short()
        );
        Ok(())
    }

    /// Adds the node's agreed state and its proof to the evidence, and
    /// returns the state. The node may learn a newer state during a change
    /// (from another proposer), and the proposer then builds on it, so its
    /// proof must be here to send as the predecessor.
    fn record_agreed(&self) -> Chosen {
        let learned = self.node.learned();
        let chosen = &learned.chosen;
        self.add_value(
            Header::of(self.node.cluster_id, &chosen.value),
            &chosen.value,
        );
        self.add_share((*learned.cert).clone());
        (**chosen).clone()
    }

    fn add_value(&self, header: Header, value: &Agreed) {
        self.collected
            .lock()
            .values
            .entry(header)
            .or_insert_with(|| value.clone());
    }

    /// Cache quorum checks per complete context. Any changed signature
    /// invalidates the cached result, including replacement of an existing vote.
    ///
    /// Evidence is complete only with a quorum of the acceptor set this node
    /// trusts for its configuration (see `Trusted`). The configuration in
    /// the certificate proves nothing by itself: one acceptor could name
    /// itself the only acceptor. The acceptors' keys come from the value the
    /// share is about, which is added first (see `add_value`), and from this
    /// node's state.
    fn add_share(&self, share: Certificate) {
        let learned = self.node.learned();
        let trusted = self.node.trusted();
        let mut guard = self.collected.lock();
        let c = &mut *guard;
        let states: Vec<&ClusterState> = c
            .values
            .get(&share.header)
            .map(|v| &v.value)
            .into_iter()
            .chain([learned.chosen.state()])
            .collect();
        let keys = Keys(&states);
        let key = (share.header.clone(), share.ballot.clone(), share.verified);
        match c.shares.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                let complete = trusted.check(&share, keys).is_ok();
                entry.insert(Evidence {
                    cert: share,
                    complete,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let e = entry.get_mut();
                let changed = share
                    .sigs
                    .iter()
                    .any(|(signer, sig)| e.cert.sigs.get(signer) != Some(sig));
                if changed {
                    e.cert.sigs.extend(share.sigs);
                    e.complete = trusted.check(&e.cert, keys).is_ok();
                }
            }
        }
    }

    pub fn certify(&self, chosen: &Chosen) -> Option<Certificate> {
        let header = Header::of(self.node.cluster_id, &chosen.value);
        self.collected
            .lock()
            .shares
            .values()
            .find(|e| e.complete && e.cert.proves_header(&header, chosen.ballot.as_ref()))
            .map(|e| e.cert.clone())
            .or_else(|| {
                let c = self.node.learned().cert;
                c.proves_header(&header, chosen.ballot.as_ref())
                    .then(|| (*c).clone())
            })
    }

    pub fn transitions(&self) -> Vec<Certificate> {
        self.collected.lock().transitions()
    }

    fn base(&self, config: u64, header: Option<&Header>) -> Option<Proven> {
        let c = self.collected.lock();
        // Index lookup replaces the value/certificate cross product. Choose
        // the winner using compact headers, then clone its state exactly once.
        let mut best = None;
        for e in c.shares.values().filter(|e| e.complete) {
            for (candidate, opened) in std::iter::once((e.cert.header.clone(), false))
                .chain(e.cert.header.opened().map(|h| (h, true)))
            {
                if candidate.config.number != config || header.is_some_and(|h| *h != candidate) {
                    continue;
                }
                let value = c.values.get(&candidate).map(|v| (v, false)).or_else(|| {
                    opened
                        .then(|| c.values.get(&e.cert.header))
                        .flatten()
                        .map(|v| (v, true))
                });
                if let Some((value, needs_open)) = value
                    && best
                        .as_ref()
                        .is_none_or(|(version, _, _, _, _)| *version < candidate.version)
                {
                    best = Some((candidate.version, value, needs_open, opened, &e.cert));
                }
            }
        }
        let (_, value, needs_open, opened, cert) = best?;
        Some(Proven {
            chosen: Chosen {
                value: if needs_open {
                    value.open()?
                } else {
                    value.clone()
                },
                ballot: (!opened).then(|| cert.ballot.clone()),
            },
            cert: cert.clone(),
            transitions: c.transitions(),
        })
    }

    /// The verification certificate for `value` at `ballot`. It is asked for
    /// once per round: every accept request of the round gets the same
    /// answer, so a failed verification isn't sent to the acceptors again.
    async fn verification(&self, ballot: &Ballot<NodeId>, value: &Agreed) -> Result<Certificate> {
        let mut cache = self.verified.lock().await;
        let round = (value.config.number, ballot.clone());
        let header = Header::of(self.node.cluster_id, value);
        if let Some((h, result)) = cache.get(&round) {
            ensure!(*h == header, "conflicting candidate");
            return result.clone().map_err(anyhow::Error::msg);
        }
        let started = std::time::Instant::now();
        let result = self.collect_verification(ballot, value, &header).await;
        debug!(ok = result.is_ok(), elapsed = ?started.elapsed(), "verification");
        let saved = result
            .as_ref()
            .map(Clone::clone)
            .map_err(|e| format!("{e:#}"));
        cache.insert(round, (header, saved));
        result
    }

    /// Asks the acceptors to verify `value`, with `header`, at `ballot`, and
    /// merges their votes until a quorum has voted.
    async fn collect_verification(
        &self,
        ballot: &Ballot<NodeId>,
        value: &Agreed,
        header: &Header,
    ) -> Result<Certificate> {
        let round = (value.config.number, ballot.clone());
        let evidence: Vec<_> = self
            .collected
            .lock()
            .promises
            .get(&round)
            .ok_or_else(|| anyhow::anyhow!("missing prepare evidence"))?
            .values()
            .cloned()
            .collect();
        let learned = self.node.learned();
        let states = [&value.value, learned.chosen.state()];
        let keys = Keys(&states);
        let highest = promises(self.node.cluster_id, &value.config, ballot, &evidence, keys)?;
        let base = self.base(value.config.number, highest.as_ref().map(|h| &h.header));
        // The states go as steps from this node's state (see `steps`).
        let encoder = self.node.encoder(learned.cert.header.state);
        let v = Verification {
            ballot: ballot.clone(),
            value: encoder.agreed(value, &header.state),
            promises: evidence,
            base: base.as_ref().map(|b| encoder.proven(b)),
        };
        let requests = value.config.acceptors.iter().map(|to| {
            let (v, learned) = (v.clone(), &learned);
            async move {
                self.require_present(to)?;
                let share = self
                    .node
                    .call_relative::<svc::Verify, _, _>(
                        *to,
                        learned,
                        v,
                        super::consensus::REQUEST_TIMEOUT,
                    )
                    .await?;
                ensure!(
                    share.sigs.len() == 1 && share.sigs.contains_key(to),
                    "verification reply must contain only its sender's vote"
                );
                share.check_signer(to, keys)?;
                Ok::<Certificate, anyhow::Error>(share)
            }
        });
        let mut pending: futures_util::stream::FuturesUnordered<_> = requests.collect();
        let mut merged: Option<Certificate> = None;
        let mut errors = Vec::new();
        while let Some(reply) = pending.next().await {
            let c = match reply {
                Ok(c) => c,
                Err(e) => {
                    errors.push(format!("{e:#}"));
                    continue;
                }
            };
            if !c.verified || c.header != *header || c.ballot != *ballot {
                continue;
            }
            match &mut merged {
                Some(m) => m.sigs.extend(c.sigs),
                None => merged = Some(c),
            }
            let m = merged.as_ref().unwrap();
            if m.check_config(&value.config, true, keys).is_ok() {
                return Ok(m.clone());
            }
        }
        bail!(
            "could not obtain a verification quorum: {}",
            errors.join("; ")
        )
    }
}

/// Why a request to an acceptor failed, as the transport reports it to pnyx.
/// It keeps the whole chain of causes: pnyx gives it as the source of its own
/// error, so `{:#}` prints all of it.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct TransportError(#[from] anyhow::Error);

impl From<&'static str> for TransportError {
    fn from(message: &'static str) -> Self {
        TransportError(anyhow::Error::msg(message))
    }
}

impl Acceptors<'_> {
    /// Checks acceptor `to`'s answer to `req`, and keeps its evidence for
    /// the round. `learned` is what this node held when it sent `req`.
    async fn take_answer(
        &self,
        to: &NodeId,
        req: &Request<NodeId, ClusterState>,
        learned: &super::Learned,
        answer: PaxosAnswer,
    ) -> Result<Reply<NodeId, ClusterState>, TransportError> {
        let (config, ballot) = round_of(req);
        // `to` is an acceptor of this node's state, or of the value, if it was
        // made an acceptor since.
        let mut states = vec![learned.chosen.state()];
        if let Request::Accept { value, .. } = req {
            states.push(&value.value);
        }
        check_feedback(config, &ballot, &answer.reply)?;
        let mut checked_promise = None;
        if let Reply::Promise {
            config: c,
            ballot: b,
            accepted,
        } = &answer.reply
        {
            let signed = answer.promise.ok_or("unsigned promise")?;
            let key = Keys(&states)
                .get(to)
                .ok_or("a promise by an acceptor whose key is unknown")?;
            let p = signed
                .open(Domain::Promise, key)
                .context("checking the signed promise")?;
            if signed.signer != *to
                || p.cluster != self.node.cluster_id
                || p.config != config
                || p.ballot != ballot
                || *c != config
                || *b != ballot
            {
                return Err("promise mismatch".into());
            }
            match (accepted, &p.accepted) {
                (None, None) => {}
                (Some((ab, Some(v))), Some(cert))
                    if *ab == cert.ballot && cert.header == Header::of(self.node.cluster_id, v) =>
                {
                    // A value accepted in this round's configuration, with a
                    // quorum of the acceptors this node trusts for it. The
                    // value's own configuration proves nothing by itself.
                    let trusted = self.node.trusted();
                    let set = trusted
                        .set(config)
                        .ok_or("a promise for a configuration this node can't check")?;
                    let with_value: Vec<&ClusterState> = [&v.value]
                        .into_iter()
                        .chain(states.iter().copied())
                        .collect();
                    cert.check_config(set, cert.verified, Keys(&with_value))
                        .context("checking the promised value's proof")?;
                    self.add_value(cert.header.clone(), v);
                }
                _ => return Err("accepted body does not match signed promise".into()),
            }
            checked_promise = Some(signed);
        }
        if let Some(share) = answer.share {
            if share.verified || share.sigs.keys().any(|a| a != to) {
                return Err("invalid acceptance share".into());
            }
            let matches = match &answer.reply {
                Reply::Accepted { config, ballot } => match &req {
                    Request::Accept { value, .. } => {
                        share.header == Header::of(self.node.cluster_id, value)
                            && share.header.config.number == *config
                            && share.ballot == *ballot
                    }
                    _ => false,
                },
                Reply::Promise {
                    accepted: Some((b, Some(v))),
                    ..
                } => share.header == Header::of(self.node.cluster_id, v) && share.ballot == *b,
                _ => false,
            };
            if !matches {
                return Err("acceptance share mismatch".into());
            }
            share.check_signer(to, Keys(&states))?;
            self.add_share(share);
        } else if matches!(
            answer.reply,
            Reply::Accepted { .. }
                | Reply::Promise {
                    accepted: Some(_),
                    ..
                }
        ) {
            return Err("unsigned acceptance".into());
        }
        if let Reply::Stale { learned } = &answer.reply {
            let (cert, transitions) = answer.stale_proof.ok_or("unproved stale answer")?;
            // `learn` may ignore an already-known state. Its proof still
            // needs checking before it can enter this round's evidence cache:
            // as a voter checks a base, against the acceptor sets this node
            // trusts and those the transitions lead to.
            let held = self.node.learned();
            let keys = [learned.state(), held.chosen.state()];
            let mut trusted = self.node.trusted();
            trusted
                .follow_all(self.node.cluster_id, &transitions, Keys(&keys))
                .context("checking a stale answer's transitions")?;
            cert.check_proves(
                self.node.cluster_id,
                learned,
                Trust::Sets(&trusted),
                Some(held.chosen.state()),
            )
            .context("checking a stale answer's proof")?;
            self.node
                .learn(learned.clone(), cert.clone(), transitions)
                .await?;
            self.add_value(
                Header::of(self.node.cluster_id, &learned.value),
                &learned.value,
            );
            self.add_share(cert);
        }
        if let Some(signed) = checked_promise {
            self.collected
                .lock()
                .promises
                .entry((config, ballot))
                .or_default()
                .insert(*to, signed);
        }
        Ok(answer.reply)
    }
}

impl Transport<NodeId, ClusterState> for Acceptors<'_> {
    type Error = TransportError;
    async fn call(
        &self,
        to: &NodeId,
        mut req: Request<NodeId, ClusterState>,
    ) -> Result<Reply<NodeId, ClusterState>, TransportError> {
        self.require_present(to)?;
        // Always request the accepted body; checking a signed header must not
        // depend on an omitted value supplied by an untrusted peer.
        if let Request::Prepare { have, .. } = &mut req {
            *have = None;
        }
        let (config, _) = round_of(&req);
        // The states go as steps from this node's state (see `steps`).
        let learned = self.node.learned();
        let encoder = self.node.encoder(learned.cert.header.state);
        let (request, proof) = match &req {
            Request::Prepare {
                config,
                ballot,
                have,
            } => {
                let request = Request::Prepare {
                    config: *config,
                    ballot: ballot.clone(),
                    have: have.clone(),
                };
                (request, None)
            }
            Request::Accept {
                config,
                ballot,
                value,
            } => {
                let p = self.verification(ballot, value).await?;
                self.add_value(p.header.clone(), value);
                let request = Request::Accept {
                    config: *config,
                    ballot: ballot.clone(),
                    value: encoder.agreed(value, &p.header.state),
                };
                (request, Some(p))
            }
        };
        let wire = WireRequest {
            request,
            proof,
            base: self.base(config, None).map(|b| encoder.proven(&b)),
        };
        let started = std::time::Instant::now();
        let answer = self
            .node
            .call_relative::<svc::Paxos, _, _>(
                *to,
                &learned,
                wire,
                super::consensus::REQUEST_TIMEOUT,
            )
            .await?;
        let held = Decoder {
            reference: learned.chosen.state(),
        };
        let answer = held.paxos_answer(answer)?;
        let phase = if matches!(req, Request::Prepare { .. }) {
            "prepare"
        } else {
            "accept"
        };
        debug!(to = %to.short(), phase, elapsed = ?started.elapsed(), "acceptor answered");
        self.take_answer(to, &req, &learned, answer).await
    }
    fn learned(&self) -> Option<Chosen> {
        Some(self.record_agreed())
    }
}

/// The configuration number and ballot of `req`.
fn round_of(req: &Request<NodeId, ClusterState>) -> (u64, Ballot<NodeId>) {
    match req {
        Request::Prepare { config, ballot, .. } | Request::Accept { config, ballot, .. } => {
            (*config, ballot.clone())
        }
    }
}

/// Feedback without a quorum proof is only a bounded hint for this request.
fn check_feedback(
    config: u64,
    ballot: &Ballot<NodeId>,
    reply: &Reply<NodeId, ClusterState>,
) -> Result<()> {
    match reply {
        Reply::Rejected {
            config: c,
            ballot: b,
            promised,
        } => {
            ensure!(
                *c == config && b == ballot,
                "rejection is for another round"
            );
            ensure!(
                *promised >= *ballot
                    && promised.counter <= ballot.counter.saturating_add(pnyx::MAX_COUNTER_STEP),
                "implausible promised counter"
            );
        }
        Reply::TooHigh {
            config: c,
            ballot: b,
            limit,
        } => {
            ensure!(
                *c == config && b == ballot,
                "counter feedback is for another round"
            );
            ensure!(
                *limit >= pnyx::MAX_COUNTER_STEP && *limit < ballot.counter,
                "implausible counter limit"
            );
        }
        Reply::Accepted {
            config: c,
            ballot: b,
        } => {
            ensure!(
                *c == config && b == ballot,
                "acceptance is for another round"
            );
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests;
