//! Messages from apps on one member to apps on another.
//!
//! An app gives its daemon a message, and the daemon gives it to the other
//! member's daemon as one short request (`svc::Message`). There it waits in
//! memory until an app that listens for its namespace takes it. The daemons
//! check the form, size and number of messages, but not their meaning.
//!
//! A sender could change its own daemon, so each limit that protects a node
//! is checked on that node: by the receiver, and by a relay for what it
//! passes on.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use cheesecloth_core::{MessageId, NodeId};
use cheesecloth_net::CallError;
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore};

use super::Node;
use crate::{
    api::{ApiError, ContentView, ErrorCode, MessageView, SentState},
    proto::{AppMessage, MessageAnswer, MessageContent, svc},
};

/// The largest `params`, `result` or `error` of a message, as JSON.
pub(crate) const MAX_CONTENT: usize = 16 << 10;
/// The longest method, and the longest code of an error reply.
const MAX_METHOD: usize = 64;
/// The most a message takes in a request between daemons: its content, its
/// method and code, and room for the IDs and lengths.
const MAX_ENCODED: usize = MAX_CONTENT + 2 * MAX_METHOD + 256;
/// The longest that a sender's daemon keeps trying.
pub(crate) const MAX_TTL: Duration = Duration::from_secs(600);
/// The longest that a `message_receive` waits.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(3600);
/// Messages that wait for one app: in all, and from one member.
const QUEUE: usize = 256;
const QUEUE_PER_SENDER: usize = 32;
/// Messages this node keeps to send later: in all, and for one member.
const OUTBOX: usize = 256;
const OUTBOX_PER_MEMBER: usize = 32;
/// The most messages in one answer to an app.
const BATCH: usize = 32;
/// IDs remembered for each sender, to know a message that comes again.
const REMEMBERED: usize = 512;
/// How long one try may take. The other daemon answers at once.
const TRY_TIMEOUT: Duration = Duration::from_secs(10);
/// How often kept messages are tried again.
const RETRY: Duration = Duration::from_secs(5);
/// Messages this node sends at once. The others wait, so that messages take
/// only a few of the streams that consensus also uses.
const SENDING: usize = 8;
/// From one member to another: this many a second, and this many at once.
const RATE: (f64, f64) = (10.0, 20.0);
/// What a relay passes on for one member, to all others.
const RELAY_RATE: (f64, f64) = (50.0, 100.0);

/// Namespaces that apps can't use.
const RESERVED: &str = "cheesecloth";

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}

fn word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Checks the name of a namespace that an app listens for or sends to.
fn check_namespace(namespace: &str) -> Result<(), ApiError> {
    if namespace.len() > MAX_METHOD || !word(namespace) {
        return Err(invalid(format!(
            "{namespace:?} is not a namespace: use a-z, 0-9, _ and -, at most {MAX_METHOD} \
             characters"
        )));
    }
    if namespace == RESERVED {
        return Err(invalid(format!("the namespace {RESERVED} is reserved")));
    }
    Ok(())
}

/// The namespace of `method`, if it is a valid method.
fn namespace_of(method: &str) -> Result<&str, ApiError> {
    let parts = method.split_once('.');
    let Some((namespace, _)) = parts.filter(|(_, name)| name.split('.').all(word)) else {
        return Err(invalid(format!(
            "{method:?} is not a method: use namespace.name, such as file.offer"
        )));
    };
    if method.len() > MAX_METHOD {
        return Err(invalid(format!(
            "a method has at most {MAX_METHOD} characters"
        )));
    }
    check_namespace(namespace)?;
    Ok(namespace)
}

impl AppMessage {
    /// Checks form and size, and returns the namespace.
    fn check(&self) -> Result<&str, ApiError> {
        let namespace = namespace_of(&self.method)?;
        let (size, json) = match &self.content {
            MessageContent::Request(params) => (params.len(), Some(params)),
            MessageContent::Reply { result: Ok(r), .. } => (r.len(), Some(r)),
            MessageContent::Reply { result: Err(e), .. } => {
                if e.code.len() > MAX_METHOD || !word(&e.code) {
                    return Err(invalid(format!(
                        "an error code has only a-z, 0-9, _ and -, and at most {MAX_METHOD} \
                         characters"
                    )));
                }
                (e.message.len(), None)
            }
        };
        if size > MAX_CONTENT {
            return Err(ApiError::new(
                ErrorCode::MessageTooLarge,
                format!("the message has {size} bytes; the most is {MAX_CONTENT}"),
            ));
        }
        if let Some(json) = json {
            serde_json::from_str::<serde_json::Value>(json)
                .map_err(|e| invalid(format!("the content is not JSON: {e}")))?;
        }
        Ok(namespace)
    }
}

/// Counts events for each member. Each may do `burst` at once, and gets
/// `per_sec` more each second, up to `burst` again.
struct Rate {
    per_sec: f64,
    burst: f64,
    left: HashMap<NodeId, (f64, Instant)>,
}

impl Rate {
    fn new((per_sec, burst): (f64, f64)) -> Self {
        Self {
            per_sec,
            burst,
            left: HashMap::new(),
        }
    }

    fn allow(&mut self, node: NodeId, now: Instant) -> bool {
        let (left, at) = self.left.entry(node).or_insert((self.burst, now));
        let gained = now.saturating_duration_since(*at).as_secs_f64() * self.per_sec;
        *left = (*left + gained).min(self.burst);
        *at = now;
        if *left < 1.0 {
            return false;
        }
        *left -= 1.0;
        true
    }
}

/// The messages that wait for one app.
#[derive(Default)]
struct Queue {
    waiting: Mutex<VecDeque<(NodeId, AppMessage)>>,
    arrived: Notify,
}

/// A message this node tries again to deliver, until `until`.
#[derive(Clone)]
struct Kept {
    message: Arc<AppMessage>,
    until: Instant,
}

/// What this node keeps for one member.
#[derive(Default)]
struct Outbox {
    kept: Vec<Kept>,
    /// A task is sending them.
    busy: bool,
}

struct State {
    listeners: HashMap<String, Arc<Queue>>,
    /// The latest messages taken in from each member.
    seen: HashMap<NodeId, VecDeque<MessageId>>,
    outboxes: HashMap<NodeId, Outbox>,
    received: Rate,
    sent: Rate,
    relayed: Rate,
}

pub(crate) struct Messages {
    /// `Queue::waiting` may be taken while holding this, not the other way
    /// round.
    state: Mutex<State>,
    sending: Semaphore,
    /// Wakes `message_loop` early.
    wake: Notify,
}

impl Default for Messages {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                listeners: HashMap::new(),
                seen: HashMap::new(),
                outboxes: HashMap::new(),
                received: Rate::new(RATE),
                sent: Rate::new(RATE),
                relayed: Rate::new(RELAY_RATE),
            }),
            sending: Semaphore::new(SENDING),
            wake: Notify::new(),
        }
    }
}

impl Messages {
    /// Takes in a message from the member `from`.
    pub(super) fn take_in(&self, from: NodeId, message: AppMessage) -> MessageAnswer {
        if !self.state.lock().received.allow(from, Instant::now()) {
            return MessageAnswer::TooFast;
        }
        let namespace = match message.check() {
            Ok(namespace) => namespace.to_string(),
            Err(e) => return MessageAnswer::Invalid(e.message),
        };
        let mut state = self.state.lock();
        if state
            .seen
            .get(&from)
            .is_some_and(|s| s.contains(&message.id))
        {
            return MessageAnswer::Queued;
        }
        let Some(queue) = state.listeners.get(&namespace).cloned() else {
            return MessageAnswer::NoListener;
        };
        let mut waiting = queue.waiting.lock();
        let of_sender = waiting.iter().filter(|(n, _)| *n == from).count();
        if waiting.len() >= QUEUE || of_sender >= QUEUE_PER_SENDER {
            return MessageAnswer::QueueFull;
        }
        let seen = state.seen.entry(from).or_default();
        if seen.len() >= REMEMBERED {
            seen.pop_front();
        }
        seen.push_back(message.id);
        waiting.push_back((from, message));
        drop(waiting);
        queue.arrived.notify_one();
        MessageAnswer::Queued
    }

    /// Whether this node, as a relay, passes on a request to `service`.
    /// Only messages between apps have a limit.
    pub(crate) fn may_relay(&self, from: NodeId, service: u8, len: usize) -> Result<(), String> {
        use crate::proto::Service;
        if service != svc::Message::ID {
            return Ok(());
        }
        if len > MAX_ENCODED {
            return Err("the message is too large".into());
        }
        if !self.state.lock().relayed.allow(from, Instant::now()) {
            return Err("too many messages in a short time".into());
        }
        Ok(())
    }

    /// Starts to listen for `namespace`, until the listener is dropped.
    pub(crate) fn listen(self: &Arc<Self>, namespace: &str) -> Result<Listener, ApiError> {
        check_namespace(namespace)?;
        let mut state = self.state.lock();
        if state.listeners.contains_key(namespace) {
            return Err(ApiError::new(
                ErrorCode::NamespaceInUse,
                format!("another app on this node already listens for {namespace}"),
            ));
        }
        let queue = Arc::<Queue>::default();
        state.listeners.insert(namespace.into(), queue.clone());
        Ok(Listener {
            messages: self.clone(),
            namespace: namespace.into(),
            queue,
        })
    }

    /// How many namespaces have a listener.
    #[cfg(test)]
    pub(crate) fn listeners(&self) -> usize {
        self.state.lock().listeners.len()
    }

    /// Tries kept messages now rather than at the next `RETRY`.
    pub(super) fn try_now(&self) {
        self.wake.notify_one();
    }

    /// Keeps `message` to send it later.
    fn keep(&self, to: NodeId, message: Arc<AppMessage>, until: Instant) -> Result<(), ApiError> {
        let mut state = self.state.lock();
        let all: usize = state.outboxes.values().map(|o| o.kept.len()).sum();
        let outbox = state.outboxes.entry(to).or_default();
        if all >= OUTBOX || outbox.kept.len() >= OUTBOX_PER_MEMBER {
            return Err(ApiError::new(
                ErrorCode::QueueFull,
                "too many messages already wait to be sent",
            ));
        }
        outbox.kept.push(Kept { message, until });
        Ok(())
    }

    /// Forgets what is out of date: messages whose time has ended, and all
    /// about nodes that `is_member` doesn't know.
    fn prune(&self, now: Instant, is_member: impl Fn(&NodeId) -> bool) {
        let mut state = self.state.lock();
        for outbox in state.outboxes.values_mut() {
            outbox.kept.retain(|k| k.until > now);
        }
        state
            .outboxes
            .retain(|n, o| o.busy || (!o.kept.is_empty() && is_member(n)));
        state.seen.retain(|n, _| is_member(n));
        let State {
            received,
            sent,
            relayed,
            ..
        } = &mut *state;
        for rate in [received, sent, relayed] {
            rate.left.retain(|n, _| is_member(n));
        }
    }

    /// The members with kept messages that no task sends yet, each with its
    /// messages. The caller sends them, then calls `sent`.
    fn due(&self) -> Vec<(NodeId, Vec<Kept>)> {
        let mut state = self.state.lock();
        state
            .outboxes
            .iter_mut()
            .filter(|(_, o)| !o.busy && !o.kept.is_empty())
            .map(|(to, o)| {
                o.busy = true;
                (*to, o.kept.clone())
            })
            .collect()
    }

    /// Ends one round of sending to `to`: drops the messages in `done`.
    fn sent(&self, to: NodeId, done: &[MessageId]) {
        if let Some(outbox) = self.state.lock().outboxes.get_mut(&to) {
            outbox.busy = false;
            outbox.kept.retain(|k| !done.contains(&k.message.id));
        }
    }
}

/// An app that listens for a namespace. Dropping it ends that, and drops
/// the messages it has not taken.
pub(crate) struct Listener {
    messages: Arc<Messages>,
    namespace: String,
    queue: Arc<Queue>,
}

impl Listener {
    /// Whether it listens on `messages`, and not on those of a membership
    /// that has ended.
    pub(crate) fn is_of(&self, messages: &Arc<Messages>) -> bool {
        Arc::ptr_eq(&self.messages, messages)
    }

    /// The next messages. Waits up to `wait` for the first. It takes them
    /// from the queue only when it returns them, so dropping it loses none.
    async fn next(&self, wait: Duration) -> Vec<(NodeId, AppMessage)> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            {
                let mut waiting = self.queue.waiting.lock();
                if !waiting.is_empty() {
                    let n = waiting.len().min(BATCH);
                    return waiting.drain(..n).collect();
                }
            }
            let arrived = self.queue.arrived.notified();
            if tokio::time::timeout_at(deadline, arrived).await.is_err() {
                return Vec::new();
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.messages.state.lock().listeners.remove(&self.namespace);
    }
}

/// How one try to deliver a message ended.
enum Try {
    Delivered,
    /// Another try may do better.
    Later(ApiError),
    /// The other daemon will never take it.
    Refused(ApiError),
}

impl Node {
    /// Delivers a message to an app on `to`. If that fails now, keeps it and
    /// tries again for `ttl`.
    pub(crate) async fn send_message(
        &self,
        to: NodeId,
        method: String,
        content: MessageContent,
        ttl: Duration,
    ) -> Result<(MessageId, SentState)> {
        if ttl > MAX_TTL {
            bail!(invalid(format!(
                "ttl_secs is at most {}",
                MAX_TTL.as_secs()
            )));
        }
        let message = AppMessage {
            id: MessageId(rand::random()),
            method,
            content,
        };
        message.check()?;
        let id = message.id;
        let until = Instant::now() + ttl;
        match self.try_message(to, &message).await {
            Try::Delivered => Ok((id, SentState::Delivered)),
            Try::Refused(e) => bail!(e),
            Try::Later(e) if Instant::now() >= until => bail!(e),
            Try::Later(_) => {
                self.messages.keep(to, Arc::new(message), until)?;
                Ok((id, SentState::Queued))
            }
        }
    }

    async fn try_message(&self, to: NodeId, message: &AppMessage) -> Try {
        let later = |code, text: String| Try::Later(ApiError::new(code, text));
        let too_fast = || {
            let text = "too many messages to this node in a short time";
            later(ErrorCode::RateLimited, text.into())
        };
        if !self.messages.state.lock().sent.allow(to, Instant::now()) {
            return too_fast();
        }
        let _sending = self.messages.sending.acquire().await;
        let answer = self
            .call::<svc::Message>(to, message.clone(), TRY_TIMEOUT)
            .await;
        match answer {
            Ok(MessageAnswer::Queued) => Try::Delivered,
            Ok(MessageAnswer::NoListener) => later(
                ErrorCode::NoListener,
                format!("no app on {} listens for {}", to.short(), message.method),
            ),
            Ok(MessageAnswer::QueueFull) => later(
                ErrorCode::QueueFull,
                format!("the queue of the app on {} is full", to.short()),
            ),
            Ok(MessageAnswer::TooFast) => too_fast(),
            Ok(MessageAnswer::Invalid(e)) => Try::Refused(invalid(e)),
            Err(e) if matches!(e.downcast_ref(), Some(CallError::Lost(_))) => {
                later(ErrorCode::MessageUnconfirmed, format!("{e:#}"))
            }
            Err(e) => later(ErrorCode::Unreachable, format!("{e:#}")),
        }
    }

    /// Tries kept messages again, until each arrives or its time ends.
    pub(super) async fn message_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(RETRY);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.messages.wake.notified() => {}
            }
            let agreed = self.agreed();
            self.messages
                .prune(Instant::now(), |n| agreed.state().is_member(n));
            for (to, kept) in self.messages.due() {
                let node = self.clone();
                self.lifetime
                    .spawn(async move { node.send_kept(to, kept).await });
            }
        }
    }

    async fn send_kept(&self, to: NodeId, kept: Vec<Kept>) {
        let mut done = Vec::new();
        for Kept { message, until } in kept {
            if until <= Instant::now() {
                continue;
            }
            match self.try_message(to, &message).await {
                Try::Delivered => done.push(message.id),
                Try::Refused(e) => {
                    tracing::debug!(peer = %to.short(), "message refused: {e}");
                    done.push(message.id);
                }
                // The next one may be for another app.
                Try::Later(e) if matches!(e.code, ErrorCode::NoListener | ErrorCode::QueueFull) => {
                }
                Try::Later(_) => break,
            }
        }
        self.messages.sent(to, &done);
    }

    /// Waits for messages to `listener`, as its app sees them.
    pub(crate) async fn receive_messages(
        &self,
        listener: &Listener,
        wait: Duration,
    ) -> Result<Vec<MessageView>> {
        let received = listener.next(wait).await;
        let agreed = self.agreed();
        let json = |text: String| -> Result<serde_json::Value, ApiError> {
            serde_json::from_str(&text)
                .map_err(|e| ApiError::new(ErrorCode::InternalError, e.to_string()))
        };
        received
            .into_iter()
            .map(|(from, message)| {
                let member = agreed.state().members.get(&from);
                Ok(MessageView {
                    id: message.id,
                    from,
                    from_name: member.map(|m| m.info.name.clone()).unwrap_or_default(),
                    method: message.method,
                    content: match message.content {
                        MessageContent::Request(params) => ContentView::Request {
                            params: json(params)?,
                        },
                        MessageContent::Reply { to, result: Ok(r) } => ContentView::Done {
                            reply_to: to,
                            result: json(r)?,
                        },
                        MessageContent::Reply { to, result: Err(e) } => ContentView::Failed {
                            reply_to: to,
                            error: e,
                        },
                    },
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
