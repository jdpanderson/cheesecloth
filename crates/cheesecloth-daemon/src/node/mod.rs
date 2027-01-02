//! A running cluster member: consensus, soft state, reachability and the
//! loops that keep them up to date.
//!
//! - `view`: what this node knows about the members.
//! - `consensus`: agreeing on changes, and learning agreed states.
//! - `round`: authenticated CASPaxos rounds, which `consensus` runs.
//! - `acceptors`: choosing the acceptor set.
//! - `join`: the member side of invite redemption.
//! - `messages`: messages between apps on different members.
//! - `softsync`: publishing and spreading soft state.
//! - `reach`: reachability, the relay role and connections.
//! - `problem`: reporting lasting failures of repeated work.
//! - `proof`: proof that a state was agreed.
//! - `steps`: agreed states on the wire, sent as steps.

pub(crate) mod acceptors;
mod consensus;
mod join;
#[cfg(test)]
mod lifecycle_tests;
pub(crate) mod messages;
pub(crate) mod problem;
pub mod proof;
mod reach;
pub(crate) mod round;
mod softsync;
pub(crate) mod steps;
#[cfg(test)]
mod tests;
mod view;

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use cheesecloth_core::{ClusterId, Identity, NodeId, WgKey, state::ClusterState};
use cheesecloth_net::{BoxFuture, Net};
use parking_lot::Mutex;
use pnyx::{Proposer, store::Stored};
use tokio::sync::{Notify, watch};

pub(crate) use consensus::Refused;
pub use reach::LocalFacts;
use steps::{Answer, Reference, Relative, WireState};

use crate::{
    Options, RelayMode,
    files::Files,
    lifetime,
    portmap::PortMaps,
    proto::*,
    soft::{SoftState, SoftTable},
    wgrec::WgState,
};

/// An agreed cluster state, with its version and acceptor set.
pub type Agreed = pnyx::Agreed<NodeId, ClusterState>;
/// An agreed cluster state, with the ballot it was accepted at.
pub type Chosen = pnyx::Chosen<NodeId, ClusterState>;
/// A node's acceptor state and proof of its latest learned value, saved to disk.
pub type StoredAcceptor = Stored<NodeId, ClusterState, proof::Certificate>;

/// An agreed state that this node has learned, with its proof. They are one
/// value, so that a reader never sees one without the other.
#[derive(Clone)]
pub struct Learned {
    pub chosen: Arc<Chosen>,
    /// The proof of `chosen` (see `proof`).
    pub cert: Arc<proof::Certificate>,
}

/// A cluster member.
///
/// **Lock order.** Several fields are behind their own mutex. Code that holds
/// more than one takes them in this order, and never holds one across an
/// `.await`: `facts`, then `soft`, then `published`, then `wg`.
///
/// `proposer`, `learning` and `acceptor` are async mutexes, held across
/// `.await`: saving to disk runs on tokio's blocking threads, so a slow disk
/// doesn't stop other tasks. They are taken in this order: `proposer`, then
/// `learning`, then `acceptor` (a change holds `proposer` while this node's
/// own acceptor answers it). None of the other locks is held while waiting
/// for them. `proposer` allows one change at a time.
///
/// `steps` is never held with another of these locks.
///
/// `state` is a watch: it's read by cloning the `Arc`s out of it, which takes
/// no lock that could wait on these, so it may be read while holding one.
/// It's written only while holding `learning`, as is `transitions`, which is
/// taken after `acceptor` and never held across an `.await`. `transitions`
/// is written before `state`, so it is never behind: a reader that needs
/// both reads `state` first.
pub struct Node {
    pub opts: Arc<Options>,
    pub cluster_id: ClusterId,
    pub me: NodeId,
    pub identity: Arc<Identity>,
    pub wg_private: [u8; 32],
    pub wg_public: WgKey,
    pub net: Net,
    /// The latest agreed state this node has learned, with its proof.
    pub state: watch::Sender<Learned>,
    /// The transitions this node has checked, to help nodes that are behind.
    transitions: Mutex<proof::Transitions>,
    /// The steps of the states this node learned, to send states as steps.
    steps: Mutex<steps::StepLog>,
    /// This node's acceptor. Any member may be named an acceptor.
    acceptor: Arc<tokio::sync::Mutex<StoredAcceptor>>,
    proposer: tokio::sync::Mutex<Proposer<NodeId, ClusterState>>,
    /// Serialises saving learned states, so an older one never overwrites a
    /// newer one on disk.
    learning: tokio::sync::Mutex<()>,
    /// A fetch of a newer state is in progress.
    fetching: AtomicBool,
    /// Acceptors not seen present, and since when.
    absent: Mutex<HashMap<NodeId, Instant>>,
    /// A lasting failure of the acceptors check.
    acceptors_problem: problem::Problem,
    /// A lasting failure to update this node's member record.
    record_problem: problem::Problem,
    /// A lasting failure to fetch a newer state.
    catch_up_problem: problem::Problem,
    /// Messages between apps. Its lock is never held with another.
    pub(crate) messages: Arc<messages::Messages>,
    pub(crate) files: Files,
    pub soft: Mutex<SoftTable>,
    pub facts: Mutex<LocalFacts>,
    portmaps: Option<PortMaps>,
    /// Shared, so that work that calls the backend can take it to a
    /// blocking thread (see `wgrec::with_wg`).
    pub wg: Arc<Mutex<WgState>>,
    /// Wakes the WireGuard reconciler early.
    pub wake: Notify,
    /// Wakes the soft state loop early, to publish a new state version.
    publish: Notify,
    /// Our soft state as last published.
    published: Mutex<Option<SoftState>>,
    /// The sequence number of our last published soft state.
    soft_seq: AtomicU64,
    /// Signalled when this node is no longer a member.
    pub removed: Notify,
    pub(crate) lifetime: Arc<lifetime::Lifetime>,
    stopping: tokio::sync::Mutex<()>,
}

impl Node {
    /// Lasting failures of this node's repeated work, as status warnings.
    pub fn problems(&self) -> Vec<String> {
        [
            &self.acceptors_problem,
            &self.record_problem,
            &self.catch_up_problem,
        ]
        .into_iter()
        .filter_map(|p| p.warning())
        .collect()
    }

    /// Starts a member from its acceptor state in `files`, which holds the
    /// latest agreed state it has learned.
    pub fn start(
        opts: Arc<Options>,
        cluster_id: ClusterId,
        identity: Arc<Identity>,
        wg_private: [u8; 32],
        net: Net,
        files: Files,
    ) -> Result<Arc<Node>> {
        let me = identity.node_id();
        // A state directory from an older version of cheesecloth has other
        // files, or files in another format.
        let unreadable = || {
            format!(
                "can't read the cluster state in {}; it may be from an older version of \
                 cheesecloth. To start over, delete cluster.json, acceptor.* and state.bin \
                 (if present) there, then run `cheesecloth init` or `cheesecloth join` again",
                files.dir.display()
            )
        };
        let acceptor = StoredAcceptor::open_existing(files.acceptor())
            .with_context(unreadable)?
            .with_context(unreadable)?;
        let learned: Chosen = acceptor
            .acceptor()
            .learned()
            .cloned()
            .with_context(unreadable)?;
        let cert = acceptor
            .acceptor()
            .proof()
            .cloned()
            .with_context(unreadable)?;
        cert.check_proves(cluster_id, &learned, proof::Trust::SelfCertified, None)
            .context("the saved consensus state does not match the cluster record")?;
        learned
            .state()
            .fits_this_build()
            .map_err(anyhow::Error::msg)?;
        // Transitions only help other nodes catch up: losing them is no
        // reason not to start.
        let transitions = proof::Transitions::load(&files.transitions()).unwrap_or_else(|e| {
            tracing::warn!("can't read the saved transitions, starting without them: {e}");
            proof::Transitions::default()
        });
        let portmaps = if opts.port_mapping {
            let external = files.load_or_create_external_ports()?;
            Some(PortMaps::start(opts.wg_port, opts.listen_port, external))
        } else {
            None
        };
        let node = Arc::new(Node {
            wg: Arc::new(Mutex::new(WgState::new(&opts))),
            opts,
            cluster_id,
            me,
            identity,
            wg_public: cheesecloth_wg::public_key(&wg_private),
            wg_private,
            net,
            proposer: tokio::sync::Mutex::new(Proposer::new(me, learned.clone())),
            state: watch::Sender::new(Learned {
                chosen: Arc::new(learned),
                cert: Arc::new(cert),
            }),
            transitions: Mutex::new(transitions),
            steps: Mutex::default(),
            acceptor: Arc::new(tokio::sync::Mutex::new(acceptor)),
            learning: tokio::sync::Mutex::new(()),
            fetching: AtomicBool::new(false),
            absent: Mutex::default(),
            acceptors_problem: problem::Problem::new("checking the acceptors"),
            record_problem: problem::Problem::new("updating this node's member record"),
            catch_up_problem: problem::Problem::new("catching up to the latest state"),
            messages: Arc::default(),
            files,
            soft: Mutex::default(),
            facts: Mutex::default(),
            portmaps,
            wake: Notify::new(),
            publish: Notify::new(),
            published: Mutex::default(),
            soft_seq: AtomicU64::new(0),
            removed: Notify::new(),
            lifetime: Arc::default(),
            stopping: tokio::sync::Mutex::new(()),
        });
        // Until a dial-back gives a result, a node that was a relay
        // (because it was public) stays one. A restart doesn't remove it.
        let was_relay = node
            .agreed()
            .state()
            .members
            .get(&me)
            .is_some_and(|m| crate::soft::relay_role(m, None));
        if node.opts.relay == RelayMode::Auto && was_relay {
            node.facts.lock().public = true;
        }
        node.refresh_facts();
        Ok(node)
    }

    /// Starts the background loops.
    pub fn spawn_loops(self: &Arc<Self>) {
        let n = self.clone();
        self.lifetime
            .spawn(async move { n.soft_state_loop().await });
        let n = self.clone();
        self.lifetime
            .spawn(async move { n.connection_loop().await });
        let n = self.clone();
        self.lifetime
            .spawn(async move { n.reachability_loop().await });
        let n = self.clone();
        self.lifetime.spawn(async move { n.acceptors_loop().await });
        let n = self.clone();
        self.lifetime.spawn(async move { n.ping_loop().await });
        let n = self.clone();
        self.lifetime.spawn(async move { n.message_loop().await });
        let n = self.clone();
        self.lifetime
            .spawn(async move { crate::wgrec::run(n).await });
        let n = self.clone();
        self.lifetime
            .spawn(async move { n.membership_watch().await });
        let n = self.clone();
        self.lifetime
            .spawn(async move { crate::clock::run(n).await });
    }

    /// Stops all work before shared resources can be removed or reused.
    pub(crate) async fn quiesce(&self) {
        self.lifetime.stop().await;
    }

    /// A failed interface removal retains its backend for the next attempt.
    pub async fn stop(&self) -> Result<()> {
        let _stopping = self.stopping.lock().await;
        self.quiesce().await;
        if let Some(p) = &self.portmaps {
            p.stop().await;
        }
        for c in self.net.connections() {
            self.net.disconnect(&c.node);
        }
        // Removing the interface waits for the OS, for seconds with
        // userspace WireGuard: on a blocking thread, not a worker. The
        // node's lifetime has stopped, so it can't lend one.
        let wg = self.wg.clone();
        tokio::task::spawn_blocking(move || wg.lock().down())
            .await
            .context("removing the WireGuard interface")?
    }

    /// Serves a member's request for one of the control-plane services.
    pub fn handle(
        self: &Arc<Self>,
        from: NodeId,
        service: u8,
        body: Vec<u8>,
    ) -> BoxFuture<Result<Vec<u8>, String>> {
        let node = self.clone();
        Box::pin(async move {
            node.lifetime
                .run(async {
                    match service {
                        svc::Paxos::ID => node.answer::<svc::Paxos>(from, &body).await,
                        svc::Verify::ID => node.answer::<svc::Verify>(from, &body).await,
                        svc::Fetch::ID => node.answer::<svc::Fetch>(from, &body).await,
                        svc::State::ID => node.answer::<svc::State>(from, &body).await,
                        svc::Commit::ID => node.answer::<svc::Commit>(from, &body).await,
                        svc::Punch::ID => node.answer::<svc::Punch>(from, &body).await,
                        svc::Message::ID => node.answer::<svc::Message>(from, &body).await,
                        svc::Ping::ID => node.answer::<svc::Ping>(from, &body).await,
                        _ => bail!("unknown service {service}"),
                    }
                })
                .await
                .and_then(|answer| answer)
                .map_err(for_peer)
        })
    }

    /// Answers one request to service `S`: decodes it, serves it, and
    /// encodes the answer.
    async fn answer<S: Service>(&self, from: NodeId, body: &[u8]) -> Result<Vec<u8>>
    where
        Self: Serve<S>,
    {
        let request = postcard::from_bytes(body).context("decoding the request")?;
        let response = Serve::<S>::serve(self, from, request).await?;
        postcard::to_stdvec(&response).context("encoding the answer")
    }

    /// Asks `to` for service `S` and returns its answer. A request to this
    /// node itself is served here, without the control plane or `timeout`.
    pub(crate) async fn call<S: Service>(
        &self,
        to: NodeId,
        request: S::Request,
        timeout: Duration,
    ) -> Result<S::Response>
    where
        Self: Serve<S>,
    {
        if to == self.me {
            return Serve::<S>::serve(self, self.me, request).await;
        }
        let body = postcard::to_stdvec(&request).context("encoding the request")?;
        let bytes = self.net.request(to, S::ID, body, timeout).await?;
        postcard::from_bytes(&bytes).context("decoding the answer")
    }

    /// Sends states as steps from the state with hash `reference` (see
    /// `steps`).
    pub(crate) fn encoder(&self, reference: [u8; 32]) -> steps::Encoder<'_> {
        steps::Encoder {
            reference,
            log: &self.steps,
        }
    }

    /// Asks `to` for service `S`, with the states in `body` sent as steps
    /// from `reference`, this node's learned state (see `steps`). If `to`
    /// doesn't hold that state, asks again with the state itself.
    pub(crate) async fn call_relative<S, B, T>(
        &self,
        to: NodeId,
        reference: &Learned,
        body: B,
        timeout: Duration,
    ) -> Result<T>
    where
        S: Service<Request = Relative<B>, Response = Answer<T>>,
        Self: Serve<S>,
        B: Clone,
    {
        let held = Relative {
            reference: Reference::Held(reference.cert.header.state),
            body: body.clone(),
        };
        if let Answer::Done(answer) = self.call::<S>(to, held, timeout).await? {
            return Ok(answer);
        }
        let sent = Relative {
            reference: Reference::Sent(Box::new(reference.chosen.state().clone())),
            body,
        };
        match self.call::<S>(to, sent, timeout).await? {
            Answer::Done(answer) => Ok(answer),
            Answer::Missing => bail!("{} lacks the state sent to it", to.short()),
        }
    }

    /// Serves a request on the join stream (possibly from a non-member).
    pub fn handle_join(
        self: &Arc<Self>,
        from: NodeId,
        body: Vec<u8>,
    ) -> BoxFuture<Result<Vec<u8>, String>> {
        let node = self.clone();
        Box::pin(async move {
            node.lifetime
                .run(async {
                    let request =
                        postcard::from_bytes(&body).context("decoding the join request")?;
                    let reply = node.join_request(from, request).await?;
                    postcard::to_stdvec(&reply).context("encoding the join answer")
                })
                .await
                .and_then(|answer| answer)
                .map_err(for_peer)
        })
    }
}

/// How this node serves the member service `S`. The one place that joins a
/// service to its handler: `Node::handle` answers peers with it, and
/// `Node::call` answers this node's requests to itself.
pub(crate) trait Serve<S: Service> {
    async fn serve(&self, from: NodeId, request: S::Request) -> Result<S::Response>;
}

impl Serve<svc::Paxos> for Node {
    async fn serve(
        &self,
        from: NodeId,
        request: Relative<round::WireRequest<WireState>>,
    ) -> Result<Answer<PaxosAnswer<WireState>>> {
        let learned = self.learned();
        let Some(held) = request.reference.resolve(&learned) else {
            return Ok(Answer::Missing);
        };
        let answer = self.handle_wire(from, &held, request.body).await?;
        Ok(Answer::Done(answer))
    }
}

impl Serve<svc::Verify> for Node {
    async fn serve(
        &self,
        from: NodeId,
        request: Relative<round::Verification<WireState>>,
    ) -> Result<Answer<proof::Certificate>> {
        let learned = self.learned();
        let Some(held) = request.reference.resolve(&learned) else {
            return Ok(Answer::Missing);
        };
        let v = request.body;
        let decoder = held.decoder();
        let v = round::Verification {
            ballot: v.ballot,
            value: decoder.agreed(v.value)?,
            promises: v.promises,
            base: v.base.map(|b| decoder.proven(b)).transpose()?,
        };
        drop(held);
        Ok(Answer::Done(self.verify_round(from, v).await?))
    }
}

impl Serve<svc::Fetch> for Node {
    async fn serve(
        &self,
        _from: NodeId,
        request: FetchRequest,
    ) -> Result<proof::Proven<WireState>> {
        Ok(self.proven_from(request.from_config, request.held))
    }
}

impl Serve<svc::State> for Node {
    async fn serve(
        &self,
        _from: NodeId,
        request: Relative<proof::Proven<WireState>>,
    ) -> Result<Answer<u64>> {
        let learned = self.learned();
        let Some(held) = request.reference.resolve(&learned) else {
            return Ok(Answer::Missing);
        };
        let proven = held.decoder().proven(request.body)?;
        drop(held);
        Ok(Answer::Done(self.take_state(proven).await?))
    }
}

impl Serve<svc::Commit> for Node {
    async fn serve(&self, from: NodeId, request: proof::Certificate) -> Result<()> {
        self.learn_commit(from, request).await
    }
}

impl Serve<svc::Punch> for Node {
    async fn serve(&self, from: NodeId, request: PunchMessage) -> Result<PunchReply> {
        Ok(crate::wgrec::handle_punch(self, from, request).await)
    }
}

impl Serve<svc::Message> for Node {
    async fn serve(&self, from: NodeId, request: AppMessage) -> Result<MessageAnswer> {
        Ok(self.messages.take_in(from, request))
    }
}

impl Serve<svc::Ping> for Node {
    async fn serve(&self, _from: NodeId, _request: ()) -> Result<()> {
        Ok(())
    }
}

impl Node {
    /// Notices when this node stops being a member (removed, or left).
    async fn membership_watch(self: Arc<Self>) {
        let mut rx = self.state.subscribe();
        loop {
            let member = rx.borrow_and_update().chosen.state().is_member(&self.me);
            // Soft state follows the membership: drop entries of former
            // members, and take in entries that arrived before a new
            // member's join reached us.
            let merged = {
                let agreed = self.agreed();
                let mut table = self.soft.lock();
                table.prune(|n| agreed.state().is_member(n));
                table.retry_parked(agreed.state())
            };
            if !merged.is_empty() {
                self.wake.notify_one();
                self.spread(merged, None);
            }
            if !member {
                tracing::warn!("this node is no longer a member of the cluster");
                self.removed.notify_one();
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// An error as the peer gets it: text, with its whole chain of causes. The
/// one place where a handler's error becomes text.
fn for_peer(error: anyhow::Error) -> String {
    format!("{error:#}")
}
