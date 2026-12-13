//! The member side of joining: redeeming invites, and answering joiners who
//! ask about their join (including retries after a lost answer).

use std::time::Duration;

use anyhow::{Context, Result, bail};
use cheesecloth_core::{
    NodeId,
    state::{Command, CommandError, Outcome},
};
use tracing::info;

use super::Node;
use crate::proto::{JoinMessage, JoinRefusal, JoinReply};

impl Node {
    pub(super) async fn join_request(&self, from: NodeId, msg: JoinMessage) -> Result<JoinReply> {
        match msg {
            JoinMessage::Redeem {
                secret,
                info,
                max_members,
            } => {
                if info.signer != from {
                    bail!("the member record must be signed by the connecting key");
                }
                // A joiner whose build can't take part is refused before
                // anything is submitted, so its token stays live for a build
                // that can. This tells it nothing about the token.
                let network = self
                    .agreed()
                    .state()
                    .settings()
                    .map_or(0, |s| s.max_members);
                if max_members < network {
                    let reason = JoinRefusal::TooManyMembers {
                        network,
                        joiner: max_members,
                    };
                    return Ok(JoinReply::Rejected { reason });
                }
                info!(joiner = %from.short(), "redeeming an invite");
                // Otherwise always submitted, so a live token is burnt
                // whatever happens.
                let res = self
                    .submit(Command::RedeemInvite {
                        secret,
                        joiner: info,
                    })
                    .await;
                let e = match res {
                    Ok(Outcome::Joined { .. }) => return self.joined_reply(from).await,
                    Ok(Outcome::Pending { proposal }) => {
                        return Ok(JoinReply::Pending { proposal });
                    }
                    Ok(other) => bail!("unexpected outcome {other:?}"),
                    Err(e) => e,
                };
                // A joiner retries when an answer was lost. If its first
                // redemption went through, answer as that one would have.
                let retry_of_success = matches!(
                    e.downcast_ref::<CommandError>(),
                    Some(
                        CommandError::AlreadyMember
                            | CommandError::AlreadyPending
                            | CommandError::InviteUnknown
                    )
                );
                if retry_of_success && let Some(reply) = self.earlier_redemption(from).await? {
                    return Ok(reply);
                }
                // The cluster's refusal goes back typed; other failures as
                // text.
                match e.downcast::<CommandError>() {
                    Ok(refusal) => Ok(JoinReply::Rejected {
                        reason: JoinRefusal::Command(refusal),
                    }),
                    Err(e) => Err(e),
                }
            }
            JoinMessage::Status { proposal } => {
                if self.is_member(&from) {
                    return self.joined_reply(from).await;
                }
                let agreed = self.agreed();
                let st = agreed.state();
                let pending = st.pending_join(&from) == Some(proposal);
                // A member that hasn't seen the proposal yet is behind; it
                // mustn't tell the joiner to give up.
                let not_seen_yet = proposal.sequence() >= st.next_proposal;
                Ok(if pending || not_seen_yet {
                    JoinReply::Pending { proposal }
                } else {
                    JoinReply::Rejected {
                        reason: JoinRefusal::RejectedOrExpired,
                    }
                })
            }
        }
    }

    /// The join a node already has, if any: it's a member, or its join is
    /// waiting for approvals. The refusal that led here was agreed, so this
    /// node's state already has the earlier redemption.
    async fn earlier_redemption(&self, joiner: NodeId) -> Result<Option<JoinReply>> {
        if self.is_member(&joiner) {
            return self.joined_reply(joiner).await.map(Some);
        }
        let pending = self.agreed().state().pending_join(&joiner);
        Ok(pending.map(|proposal| JoinReply::Pending { proposal }))
    }

    /// Waits until the local state has the new member, then sends the state
    /// and a bounded seed of current addresses.
    async fn joined_reply(&self, joiner: NodeId) -> Result<JoinReply> {
        let mut rx = self.state.subscribe();
        let wait = rx.wait_for(|a| a.chosen.state().is_member(&joiner));
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .context("timed out waiting to learn the join")??;
        let proven = self.proven(u64::MAX);
        let soft = self
            .soft
            .lock()
            .seed(self.me, &proven.chosen.state().members);
        Ok(JoinReply::Joined {
            cluster_id: self.cluster_id,
            state: Box::new(proven.chosen),
            cert: Box::new(proven.cert),
            soft,
        })
    }
}
