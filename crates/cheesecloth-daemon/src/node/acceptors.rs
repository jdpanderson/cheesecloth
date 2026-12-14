//! Adaptive voter selection. Every transition is certified by the installed
//! configuration. Reachability never changes voting authority by itself.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use cheesecloth_core::{
    NodeId,
    state::{ClusterState, Command, MAX_ACCEPTORS, MIN_PROTECTED_ACCEPTORS, Outcome, Permission},
};
use futures_util::StreamExt;
use pnyx::Change;
use tracing::{debug, info};

use super::{
    Node,
    consensus::{Refused, short},
};
use crate::proto::{Service, svc};

/// Only members with this permission are acceptors.
const VOTE: Permission = Permission::Vote;
/// An acceptor that no member has seen for this long is replaced.
const ABSENT_AFTER: Duration = Duration::from_secs(600);
/// How often the acceptor set is checked. Checking sends nothing.
const CHECK_EVERY: Duration = Duration::from_secs(10);
/// How often a voter makes sure it has seen each member with `vote` alive
/// itself (see `Node::confirmed`).
const PING_EVERY: Duration = Duration::from_secs(60);
/// How long a member's answer counts: long enough for one lost ping.
const CONFIRMED_FOR: Duration = Duration::from_secs(150);
/// How long one relay gets to bring back a ping's answer.
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Pings in flight at once, well within a connection's streams.
const PINGS_AT_ONCE: usize = 8;
/// How often a voter looks for members whose answers are too old.
const PING_CHECK_EVERY: Duration = Duration::from_secs(5);

/// The members of `value` that may hold the acceptor role in its successor,
/// and the member that gave up the role in `value`'s step, if any. `value`'s
/// step must be from `base` (see `ClusterState::check_step`). The proposer
/// and every verifier work this out the same way.
///
/// A `GiveUpAcceptor` counts only if the state machine accepts it from
/// `base`. A refused one, such as a replay of an old one, is still a valid
/// step, but it gives up nothing.
pub(super) fn eligible(
    base: &ClusterState,
    value: &ClusterState,
) -> (ClusterState, Option<NodeId>) {
    let mut eligible = value.clone();
    let mut gave_up = None;
    if let Some(request) = value.step.as_ref().and_then(|s| s.command.as_ref())
        && request
            .command
            .decode()
            .is_ok_and(|body| body.command == Command::GiveUpAcceptor)
        && base.clone().apply(request) == Ok(Outcome::GaveUpAcceptor)
    {
        // `GiveUpAcceptor` removes no member, so the signer is still a
        // member of `value`.
        eligible.members.remove(&request.command.signer);
        gave_up = Some(request.command.signer);
    }
    (eligible, gave_up)
}

/// Desired size; absence only proposes a change, never installs a quorum.
fn size(st: &ClusterState, available: usize) -> usize {
    usize::from(st.settings().map_or(MAX_ACCEPTORS, |s| s.acceptors))
        .min(available)
        .max(1)
}

pub(super) fn check_policy(base: &super::Agreed, st: &ClusterState) -> Result<(), String> {
    if base.config.protected
        && st
            .settings()
            .is_some_and(|s| s.strict_security && s.acceptors < MIN_PROTECTED_ACCEPTORS)
    {
        return Err("disable strict_security before reducing the voter cap below four".into());
    }
    Ok(())
}

pub fn configuration(
    base: &super::Agreed,
    st: &ClusterState,
    acceptors: BTreeSet<NodeId>,
) -> Result<pnyx::Config<NodeId>, String> {
    let settings = st.settings().ok_or("cluster has no settings")?;
    let n = acceptors.len();
    let latched = settings.strict_security && base.config.protected;
    let protected = n >= usize::from(MIN_PROTECTED_ACCEPTORS)
        && (latched || n - pnyx::quorum(n, true) >= settings.buffer_nodes as usize);
    if latched && !protected {
        return Err("strict security forbids reducing the protected configuration".into());
    }
    Ok(base.config.successor(acceptors, protected))
}

pub fn check_set(
    next: &pnyx::Config<NodeId>,
    base: &super::Agreed,
    st: &ClusterState,
) -> Result<(), String> {
    if next.acceptors.is_empty() || next.acceptors.len() > size(st, st.with(VOTE).count()) {
        return Err("invalid acceptor count".into());
    }
    if next.acceptors.iter().any(|id| !st.has(id, VOTE)) {
        return Err("acceptor is not a member with the vote permission".into());
    }
    if *next != configuration(base, st, next.acceptors.clone())? {
        return Err("invalid configuration policy or sequence".into());
    }
    Ok(())
}

/// What is known about a member when choosing acceptors.
#[derive(Clone, Copy, Debug, Default)]
pub struct Candidate {
    pub relay: bool,
    /// Seen alive now (see `Node::present`).
    pub present: bool,
    /// Not seen for `ABSENT_AFTER`.
    pub absent: bool,
}

/// Keep eligible voters, preferring present members and relays. Fill up to
/// the configured cap with present members with the vote permission: a
/// member that isn't connected yet, such as one whose join was just
/// approved, can't help a quorum. A voter is replaced only after the grace
/// period of absence. A buffer absorbs absences without changing the
/// installed group. Members without the vote permission never vote.
pub fn choose(
    current: &BTreeSet<NodeId>,
    st: &ClusterState,
    facts: impl Fn(&NodeId) -> Candidate,
) -> BTreeSet<NodeId> {
    let available = st.with(VOTE).filter(|id| !facts(id).absent).count();
    let buffer = st.settings().map_or(0, |s| s.buffer_nodes as usize);
    let absent = current.iter().filter(|id| facts(id).absent).count();
    if absent > 0
        && absent <= buffer
        && current.len() <= size(st, st.with(VOTE).count())
        && current.iter().all(|id| st.has(id, VOTE))
        && available <= current.len()
    {
        return current.clone();
    }
    let target = size(st, available);
    let key = |id: &NodeId| {
        let f = facts(id);
        (f.absent, !f.present, !f.relay, *id)
    };
    let mut keep: Vec<NodeId> = current
        .iter()
        .filter(|a| st.has(a, VOTE) && !facts(a).absent)
        .copied()
        .collect();
    keep.sort_by_key(key);
    keep.truncate(target);
    let mut spare: Vec<NodeId> = st
        .with(VOTE)
        .filter(|m| !keep.contains(m) && facts(m).present && !facts(m).absent)
        .copied()
        .collect();
    spare.sort_by_key(key);
    let missing = target - keep.len();
    keep.extend(spare.into_iter().take(missing));
    if keep.is_empty() {
        return current.clone();
    }
    keep.into_iter().collect()
}

/// How many of `config`'s acceptors are among the `live` nodes (see
/// `Node::live`).
pub(crate) fn reachable(config: &pnyx::Config<NodeId>, live: &BTreeSet<NodeId>) -> usize {
    config.acceptors.intersection(live).count()
}

/// Whether a quorum of `config`'s acceptors is among the `live` nodes, so
/// that they could agree on changes now. A change to a set without one would
/// stop the cluster until enough of them come back.
pub(crate) fn present_quorum(config: &pnyx::Config<NodeId>, live: &BTreeSet<NodeId>) -> bool {
    reachable(config, live) >= config.quorum()
}

/// What a change of acceptors would install (see `Node::plan`).
pub(super) struct Plan {
    pub desired: BTreeSet<NodeId>,
    pub config: pnyx::Config<NodeId>,
}

impl Plan {
    /// Whether the plan changes anything: the set, or whether it's
    /// protected.
    pub fn changes(&self, agreed: &super::Agreed) -> bool {
        self.desired != *agreed.acceptors()
            || self.config.protected != agreed.active_config().protected
    }

    /// Refuses the plan if too few of the new acceptors are present to
    /// agree on anything.
    pub fn check_present(&self, live: &BTreeSet<NodeId>) -> Result<(), Refused> {
        if present_quorum(&self.config, live) {
            Ok(())
        } else {
            Err(Refused::NoPresentMajority)
        }
    }
}

impl Node {
    /// The acceptors a change should install, and their configuration: the
    /// set `choose` picks from `eligible`, the members that may vote after
    /// the change, as `configuration` names it for `next`, the state the
    /// change makes. Whether a quorum of them is present is checked apart
    /// (see `Plan::check_present`): a plan that changes nothing needs none.
    pub(super) fn plan(
        &self,
        agreed: &super::Agreed,
        eligible: &ClusterState,
        next: &ClusterState,
        live: &BTreeSet<NodeId>,
    ) -> Result<Plan, Refused> {
        let desired = choose(agreed.acceptors(), eligible, |id| self.candidate(id, live));
        let config = configuration(agreed, next, desired.clone()).map_err(Refused::Security)?;
        Ok(Plan { desired, config })
    }

    /// Why `choose` found no member in `eligible` to take an acceptor's role:
    /// none may hold it, or those that may aren't present now.
    pub(super) fn no_replacement(
        &self,
        eligible: &ClusterState,
        live: &BTreeSet<NodeId>,
    ) -> Refused {
        if eligible.with(VOTE).any(|m| !self.candidate(m, live).absent) {
            Refused::NoPresentMajority
        } else {
            Refused::NoReplacement
        }
    }

    /// Availability is an input to a proposed transition, never authority to
    /// install one. Each honest verifier checks its own observations: `live`,
    /// the nodes it knows to be alive (see `Node::live`).
    pub(super) fn check_reconfiguration(
        &self,
        base: &super::Agreed,
        value: &super::Agreed,
        live: &BTreeSet<NodeId>,
    ) -> Result<()> {
        let Some(next) = &value.next else {
            return Ok(());
        };
        let (eligible, gave_up) = eligible(&base.value, &value.value);
        if let Some(node) = gave_up {
            ensure!(
                !next.acceptors.contains(&node),
                "giving-up member remains an acceptor"
            );
        }
        let expected = choose(base.acceptors(), &eligible, |id| self.candidate(id, live));
        ensure!(
            next.acceptors.len() >= expected.len(),
            "configuration omits available voters"
        );
        ensure!(
            present_quorum(next, live),
            "new configuration has no reachable quorum"
        );
        Ok(())
    }

    /// The nodes that soft state shows reachable (see `SoftTable::live`).
    /// Any member's soft state counts, so this is a hint: voters pick and
    /// check the voters with `present`.
    pub fn live(&self) -> BTreeSet<NodeId> {
        let direct: Vec<NodeId> = self.net.connections().iter().map(|c| c.node).collect();
        self.soft.lock().live(self.me, direct)
    }

    /// The members this node has seen alive itself, recently enough to pick
    /// or check the voters with: itself, the members it has a connection
    /// to, and those that answered a request it sent through a relay within
    /// `CONFIRMED_FOR` (see `Net::confirmed`). Soft state doesn't count: a
    /// member can keep listing a node that has stopped (see
    /// `SoftTable::live`).
    pub fn confirmed(&self) -> BTreeSet<NodeId> {
        let mut confirmed = self.net.confirmed(CONFIRMED_FOR);
        confirmed.insert(self.me);
        confirmed
    }

    /// The members this node counts as present when it picks or checks the
    /// voters. A voter counts only those it has confirmed itself, and pings
    /// the others with `vote` to keep them confirmed (see `ping_loop`). A
    /// member that isn't a voter doesn't ping, so it goes by `live`. The
    /// voters check what it proposes with what they have confirmed.
    pub fn present(&self) -> BTreeSet<NodeId> {
        if self.agreed().value.acceptors().contains(&self.me) {
            self.confirmed()
        } else {
            self.live()
        }
    }

    /// While this node is a voter, pings each member with `vote` that it
    /// hasn't seen alive within `PING_EVERY`. So it has seen each one that
    /// is alive within `CONFIRMED_FOR`, even with one ping lost. A member
    /// that doesn't answer is tried again after `PING_EVERY`. A new agreed
    /// state wakes the loop, so a node that becomes a voter, or a member
    /// that joins, is pinged at once.
    pub(super) async fn ping_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(PING_CHECK_EVERY);
        let mut learned = self.state.subscribe();
        let mut tried: HashMap<NodeId, Instant> = HashMap::new();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                changed = learned.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
            tried.retain(|_, at| at.elapsed() < PING_EVERY);
            let agreed = self.agreed();
            if !agreed.value.acceptors().contains(&self.me) {
                continue;
            }
            let seen = self.net.confirmed(PING_EVERY);
            let due: Vec<NodeId> = agreed
                .state()
                .with(VOTE)
                .filter(|id| **id != self.me && !seen.contains(id) && !tried.contains_key(id))
                .copied()
                .collect();
            let now = Instant::now();
            tried.extend(due.iter().map(|id| (*id, now)));
            let node = &self;
            futures_util::stream::iter(due)
                .for_each_concurrent(PINGS_AT_ONCE, |id| async move {
                    if let Err(e) = node.ping(id).await {
                        debug!("ping: {e:#}");
                    }
                })
                .await;
        }
    }

    /// Asks `to` to show it is alive, through each relay in turn until one
    /// brings back its signed answer. A ping changes nothing, so unlike
    /// other requests it can be sent again after an answer is lost.
    async fn ping(&self, to: NodeId) -> Result<()> {
        let body = postcard::to_stdvec(&()).context("encoding the ping")?;
        let mut errors = Vec::new();
        for via in self.forwarders(&to) {
            let forward = self
                .net
                .forward_via(via, to, svc::Ping::ID, body.clone(), false);
            match tokio::time::timeout(PING_TIMEOUT, forward).await {
                Ok(Ok(Some(_))) => return Ok(()),
                Ok(Ok(None)) => errors.push(format!("via {}: no answer", via.short())),
                Ok(Err(e)) => errors.push(format!("via {}: {e:#}", via.short())),
                Err(_) => errors.push(format!("via {}: timed out", via.short())),
            }
        }
        anyhow::bail!("{} didn't answer: {}", to.short(), errors.join("; "))
    }

    /// What `choose` needs to know about `node`, given the present nodes.
    pub(super) fn candidate(&self, node: &NodeId, present: &BTreeSet<NodeId>) -> Candidate {
        let absent = self
            .absent
            .lock()
            .get(node)
            .is_some_and(|t| t.elapsed() >= ABSENT_AFTER);
        Candidate {
            relay: self.is_relay(node),
            present: present.contains(node),
            absent,
        }
    }

    pub(super) async fn acceptors_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        loop {
            tick.tick().await;
            self.acceptors_problem.record(self.check_acceptors().await);
        }
    }

    pub(super) async fn check_acceptors(&self) -> Result<()> {
        let agreed = self.agreed();
        let current = agreed.value.acceptors().clone();
        let present = self.present();
        for a in agreed.state().members.keys() {
            let mut absent = self.absent.lock();
            if present.contains(a) {
                absent.remove(a);
            } else {
                absent.entry(*a).or_insert_with(Instant::now);
            }
        }
        self.absent
            .lock()
            .retain(|n, _| agreed.state().is_member(n));
        if !current.contains(&self.me) {
            return Ok(());
        }
        // The present acceptor with the lowest node ID acts. Two acting at
        // once is still safe: one of them finds the change made.
        if current.iter().find(|a| present.contains(a)) != Some(&self.me) {
            return Ok(());
        }
        let plan = self.plan(&agreed.value, agreed.state(), agreed.state(), &present)?;
        if !plan.changes(&agreed.value) {
            return Ok(());
        }
        if !present_quorum(agreed.value.active_config(), &present) {
            anyhow::bail!("current quorum unavailable; configuration changes paused");
        }
        plan.check_present(&present)?;
        self.propose_change(|agreed| {
            let plan = match self.plan(agreed, &agreed.value, &agreed.value, &present) {
                Ok(plan) => plan,
                Err(refused) => return (Change::Keep, Err(refused)),
            };
            if !plan.changes(agreed) {
                return (Change::Keep, Ok(()));
            }
            if let Err(refused) = plan.check_present(&present) {
                return (Change::Keep, Err(refused));
            }
            info!(acceptors = ?short(&plan.desired), "changing the acceptors");
            (
                Change::Close(agreed.value.reconfigured(), plan.config),
                Ok(()),
            )
        })
        .await??;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
