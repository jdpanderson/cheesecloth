//! Agreed states on the wire, sent as steps.
//!
//! A state records the step that made it from the state before (see
//! `ClusterState::step`): the hash of that state, and a command. A step is a
//! few kilobytes at most, and a state can be hundreds. So a message that
//! carries states names a reference state that the receiver is expected to
//! hold, and sends each of its states as the steps that make it from the
//! reference state. The receiver makes each state again (see
//! `ClusterState::rebuild`) and checks it as it checks any state from a
//! peer: steps only say how to make a state, and prove nothing about it.
//!
//! A request names the sender's learned state as its reference (see
//! `Node::call_relative`). A receiver that doesn't hold that state answers
//! `Answer::Missing`, and the sender sends the request again with the state
//! itself. The states in the answer are steps from the same reference.

use std::{borrow::Cow, collections::VecDeque};

use anyhow::{Context, Result, ensure};
use cheesecloth_core::{
    NodeId,
    state::{ClusterState, Step},
};
use parking_lot::Mutex;
use pnyx::{Reply, Request};
use serde::{Deserialize, Serialize};

use super::{Agreed, Chosen, Learned, proof::Proven};
use crate::proto::PaxosAnswer;

/// The most steps that one state is sent as, and that a node keeps (see
/// `StepLog`).
pub(crate) const MAX_STEPS: usize = 32;

/// The state that a message's states are sent as steps from.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Reference {
    /// A state the receiver is expected to hold, by its hash (see
    /// `ClusterState::hash`).
    Held([u8; 32]),
    /// The state itself, for a receiver that doesn't hold it.
    Sent(Box<ClusterState>),
}

/// A message whose states are sent as steps from `reference`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Relative<T> {
    pub reference: Reference,
    pub body: T,
}

/// The answer to a `Relative` message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Answer<T> {
    Done(T),
    /// The receiver doesn't hold the reference state. The sender sends the
    /// message again with the state itself.
    Missing,
}

/// A state on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireState {
    /// The steps that make it from the reference state, oldest first: none
    /// for the reference state itself.
    Steps(Vec<Step>),
    /// The state itself, when the sender doesn't know the steps to it.
    Full(Box<ClusterState>),
}

/// The steps of the states this node learned, oldest first, to send a state
/// as steps to a node a few versions behind. Each step is from the state
/// that the step before it made.
#[derive(Debug, Default)]
pub(crate) struct StepLog {
    /// Each step, with its size on the wire.
    steps: VecDeque<(Step, usize)>,
}

impl StepLog {
    /// Records that this node learned the state with hash `to`, which `step`
    /// made, while it held the state with hash `held`.
    pub fn record(&mut self, held: &[u8; 32], to: &[u8; 32], step: Option<&Step>) {
        if to == held {
            // The opening of a configuration: the same state.
            return;
        }
        let Some(step) = step else {
            self.steps.clear();
            return;
        };
        // This node missed the steps between: the log can't reach past here.
        if step.from != *held {
            self.steps.clear();
        }
        if self.steps.len() == MAX_STEPS {
            self.steps.pop_front();
        }
        let size = postcard::to_stdvec(step).expect("serializable").len();
        self.steps.push_back((step.clone(), size));
    }

    /// The steps from the state with hash `from` up to `last`, if this log
    /// holds them all and they are no larger than `max_bytes` together.
    pub fn chain(&self, from: &[u8; 32], last: &Step, max_bytes: usize) -> Option<Vec<Step>> {
        let start = self.steps.iter().position(|(s, _)| s.from == *from)?;
        let mut size = 0;
        let mut chain = Vec::new();
        for (step, bytes) in self.steps.iter().skip(start) {
            size += bytes;
            if size > max_bytes {
                return None;
            }
            chain.push(step.clone());
            if step == last {
                return Some(chain);
            }
        }
        None
    }
}

/// Sends states as steps from the state with hash `reference`.
pub(crate) struct Encoder<'a> {
    pub reference: [u8; 32],
    pub log: &'a Mutex<StepLog>,
}

impl Encoder<'_> {
    /// `st`, whose hash is `hash`, on the wire.
    pub fn state(&self, st: &ClusterState, hash: &[u8; 32]) -> WireState {
        debug_assert_eq!(st.hash(), *hash);
        if *hash == self.reference {
            return WireState::Steps(Vec::new());
        }
        let steps = match &st.step {
            Some(step) if step.from == self.reference => Some(vec![step.clone()]),
            // No larger than the state may be, so a message with steps is
            // no larger than one with the state.
            Some(step) => self.log.lock().chain(
                &self.reference,
                step,
                cheesecloth_core::state::MAX_STATE_BYTES,
            ),
            None => None,
        };
        steps.map_or_else(|| WireState::Full(Box::new(st.clone())), WireState::Steps)
    }

    pub fn agreed(&self, a: &Agreed, hash: &[u8; 32]) -> pnyx::Agreed<NodeId, WireState> {
        pnyx::Agreed {
            version: a.version,
            config: a.config.clone(),
            next: a.next.clone(),
            value: self.state(&a.value, hash),
        }
    }

    pub fn chosen(&self, c: &Chosen, hash: &[u8; 32]) -> pnyx::Chosen<NodeId, WireState> {
        pnyx::Chosen {
            value: self.agreed(&c.value, hash),
            ballot: c.ballot.clone(),
        }
    }

    /// `p` on the wire. Its certificate holds the hash of its state.
    pub fn proven(&self, p: &Proven) -> Proven<WireState> {
        Proven {
            chosen: self.chosen(&p.chosen, &p.cert.header.state),
            cert: p.cert.clone(),
            transitions: p.transitions.clone(),
        }
    }

    /// An acceptor's answer on the wire. Its signatures hold the hashes of
    /// its states.
    pub fn paxos_answer(&self, a: PaxosAnswer) -> PaxosAnswer<WireState> {
        let reply = match a.reply {
            Reply::Promise {
                config,
                ballot,
                accepted,
            } => {
                let accepted = accepted.map(|(b, value)| {
                    let value = value.map(|v| {
                        let share = a.share.as_ref().map(|s| s.header.state);
                        self.agreed(&v, &share.unwrap_or_else(|| v.value.hash()))
                    });
                    (b, value)
                });
                Reply::Promise {
                    config,
                    ballot,
                    accepted,
                }
            }
            Reply::Stale { learned } => {
                let proof = a.stale_proof.as_ref().map(|(c, _)| c.header.state);
                let hash = proof.unwrap_or_else(|| learned.state().hash());
                Reply::Stale {
                    learned: self.chosen(&learned, &hash),
                }
            }
            Reply::Accepted { config, ballot } => Reply::Accepted { config, ballot },
            Reply::Rejected {
                config,
                ballot,
                promised,
            } => Reply::Rejected {
                config,
                ballot,
                promised,
            },
            Reply::TooHigh {
                config,
                ballot,
                limit,
            } => Reply::TooHigh {
                config,
                ballot,
                limit,
            },
        };
        PaxosAnswer {
            promise: a.promise,
            reply,
            share: a.share,
            stale_proof: a.stale_proof,
        }
    }
}

/// Makes states sent as steps from `reference` again.
pub(crate) struct Decoder<'a> {
    pub reference: &'a ClusterState,
}

impl Decoder<'_> {
    pub fn state(&self, w: WireState) -> Result<ClusterState> {
        let steps = match w {
            WireState::Full(st) => return Ok(*st),
            WireState::Steps(steps) => steps,
        };
        ensure!(steps.len() <= MAX_STEPS, "more than {MAX_STEPS} steps");
        let mut st = Cow::Borrowed(self.reference);
        for step in &steps {
            st = Cow::Owned(st.rebuild(step).context("making a state from its steps")?);
        }
        Ok(st.into_owned())
    }

    pub fn agreed(&self, a: pnyx::Agreed<NodeId, WireState>) -> Result<Agreed> {
        Ok(pnyx::Agreed {
            version: a.version,
            config: a.config,
            next: a.next,
            value: self.state(a.value)?,
        })
    }

    pub fn chosen(&self, c: pnyx::Chosen<NodeId, WireState>) -> Result<Chosen> {
        Ok(pnyx::Chosen {
            value: self.agreed(c.value)?,
            ballot: c.ballot,
        })
    }

    pub fn proven(&self, p: Proven<WireState>) -> Result<Proven> {
        Ok(Proven {
            chosen: self.chosen(p.chosen)?,
            cert: p.cert,
            transitions: p.transitions,
        })
    }

    pub fn request(&self, r: Request<NodeId, WireState>) -> Result<Request<NodeId, ClusterState>> {
        Ok(match r {
            Request::Prepare {
                config,
                ballot,
                have,
            } => Request::Prepare {
                config,
                ballot,
                have,
            },
            Request::Accept {
                config,
                ballot,
                value,
            } => Request::Accept {
                config,
                ballot,
                value: self.agreed(value)?,
            },
        })
    }

    pub fn paxos_answer(&self, a: PaxosAnswer<WireState>) -> Result<PaxosAnswer> {
        let reply = match a.reply {
            Reply::Promise {
                config,
                ballot,
                accepted,
            } => {
                let accepted = match accepted {
                    Some((b, value)) => Some((b, value.map(|v| self.agreed(v)).transpose()?)),
                    None => None,
                };
                Reply::Promise {
                    config,
                    ballot,
                    accepted,
                }
            }
            Reply::Stale { learned } => Reply::Stale {
                learned: self.chosen(learned)?,
            },
            Reply::Accepted { config, ballot } => Reply::Accepted { config, ballot },
            Reply::Rejected {
                config,
                ballot,
                promised,
            } => Reply::Rejected {
                config,
                ballot,
                promised,
            },
            Reply::TooHigh {
                config,
                ballot,
                limit,
            } => Reply::TooHigh {
                config,
                ballot,
                limit,
            },
        };
        Ok(PaxosAnswer {
            promise: a.promise,
            reply,
            share: a.share,
            stale_proof: a.stale_proof,
        })
    }
}

/// The reference state of a `Relative` message, as its receiver holds it.
pub(crate) struct Held<'a> {
    pub state: Cow<'a, ClusterState>,
    pub hash: [u8; 32],
}

impl Reference {
    /// The state this names, if it was sent or it is `learned`, the
    /// receiver's state.
    pub fn resolve(self, learned: &Learned) -> Option<Held<'_>> {
        match self {
            Reference::Held(hash) => (hash == learned.cert.header.state).then(|| Held {
                state: Cow::Borrowed(learned.chosen.state()),
                hash,
            }),
            Reference::Sent(st) => Some(Held {
                hash: st.hash(),
                state: Cow::Owned(*st),
            }),
        }
    }
}

impl Held<'_> {
    pub fn decoder(&self) -> Decoder<'_> {
        Decoder {
            reference: &self.state,
        }
    }

    pub fn encoder<'a>(&self, log: &'a Mutex<StepLog>) -> Encoder<'a> {
        Encoder {
            reference: self.hash,
            log,
        }
    }
}

#[cfg(test)]
mod tests;
