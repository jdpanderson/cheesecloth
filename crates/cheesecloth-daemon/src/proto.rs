//! Messages between daemons, carried by the control plane.

use std::net::SocketAddr;

use cheesecloth_core::{
    ClusterId, MessageId, NodeId, Signed,
    state::{ClusterState, CommandError, MemberInfo},
};
use pnyx::Reply;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    node::{Chosen, proof::Certificate},
    soft::SoftState,
};

/// A service that members ask of each other on the control plane: its
/// number, and the request and the response it carries. `Node::call` sends
/// a request and `Node` answers it as its `Serve` says, both with these
/// types, so the two sides can't disagree on them.
pub trait Service {
    /// The service's number on the wire.
    const ID: u8;
    type Request: Serialize + DeserializeOwned + Send;
    type Response: Serialize + DeserializeOwned + Send;
}

/// The member services.
pub mod svc {
    use super::{
        AppMessage, Certificate, FetchRequest, MessageAnswer, PaxosAnswer, PunchMessage,
        PunchReply, Service,
    };
    use crate::node::{
        proof::Proven,
        round::{Verification, WireRequest},
        steps::{Answer, Relative, WireState},
    };

    /// A CASPaxos request to this node's acceptor.
    pub struct Paxos;

    impl Service for Paxos {
        const ID: u8 = 1;
        type Request = Relative<WireRequest<WireState>>;
        type Response = Answer<PaxosAnswer<WireState>>;
    }

    /// "Send me your agreed state, and the transitions from this
    /// configuration on." See `FetchRequest`.
    pub struct Fetch;

    impl Service for Fetch {
        const ID: u8 = 2;
        type Request = FetchRequest;
        type Response = Proven<WireState>;
    }

    /// WireGuard hole-punch coordination.
    pub struct Punch;

    impl Service for Punch {
        const ID: u8 = 3;
        type Request = PunchMessage;
        type Response = PunchReply;
    }

    /// "Here is an agreed state": sent to removed members, and by a leaving
    /// member to the acceptors. The answer is the version the receiver
    /// holds.
    pub struct State;

    impl Service for State {
        const ID: u8 = 4;
        type Request = Relative<Proven<WireState>>;
        type Response = Answer<u64>;
    }

    /// "The value you accepted in this configuration at this ballot is
    /// agreed": its certificate.
    pub struct Commit;

    impl Service for Commit {
        const ID: u8 = 5;
        type Request = Certificate;
        type Response = ();
    }

    /// "Check this round's candidate value and endorse it." The answer is
    /// the acceptor's signed verification certificate.
    pub struct Verify;

    impl Service for Verify {
        const ID: u8 = 6;
        type Request = Relative<Verification<WireState>>;
        type Response = Answer<Certificate>;
    }

    /// A message from an app on one member to an app on another (see
    /// `node::messages`). The answer says whether the message is in the
    /// app's queue. What the app replies comes later, as a message of its
    /// own: a request that waited for a person would hold one of the
    /// streams that consensus also uses.
    pub struct Message;

    impl Service for Message {
        const ID: u8 = 8;
        type Request = AppMessage;
        type Response = MessageAnswer;
    }

    /// "Show me you are alive." A voter sends it through a relay to members
    /// it has no connection to. The member's signed answer, empty, shows
    /// the voter that the member is alive (see `Node::confirmed`).
    pub struct Ping;

    impl Service for Ping {
        const ID: u8 = 7;
        type Request = ();
        type Response = ();
    }
}

/// A message between apps (see `svc::Message`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMessage {
    /// Made by the sender's daemon, and the same each time it tries again.
    pub id: MessageId,
    /// `namespace.name`. The namespace says which app gets it.
    pub method: String,
    pub content: MessageContent,
}

/// What a message carries. JSON goes as text: no daemon reads its meaning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageContent {
    /// The parameters, as JSON.
    Request(String),
    /// The reply to the request `to`: its result as JSON, or an error.
    Reply {
        to: MessageId,
        result: Result<String, MessageError>,
    },
}

/// An app's error reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageError {
    /// For programs. The apps choose their codes.
    pub code: String,
    /// For people.
    pub message: String,
}

/// What the receiving daemon did with a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageAnswer {
    /// It is in the app's queue, now or since an earlier try.
    Queued,
    /// No app listens for its namespace.
    NoListener,
    /// The app's queue has no room.
    QueueFull,
    /// The sender sends too fast.
    TooFast,
    /// It breaks a rule on form or size.
    Invalid(String),
}

/// A fetch of the agreed state (see `svc::Fetch`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchRequest {
    /// The transitions are sent from this configuration on.
    pub from_config: u64,
    /// The hash of the state the fetching node holds. The answer sends the
    /// state as steps from it, if the node that answers knows them.
    pub held: [u8; 32],
}

/// An acceptor's answer to a CASPaxos request. On the wire, `V` is a
/// `WireState`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaxosAnswer<V = ClusterState> {
    pub promise: Option<Signed<crate::node::round::Promise>>,
    pub reply: Reply<NodeId, V>,
    /// The acceptor's signature on the value it accepted, when `reply`
    /// reports one.
    pub share: Option<Certificate>,
    /// With a stale answer: the proof of the state it carries, and the
    /// transitions from the request's configuration on.
    pub stale_proof: Option<(Certificate, Vec<Certificate>)>,
}

/// On the `join` stream, the only one open to non-members.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JoinMessage {
    /// Redeem an invite. `info` must be signed by the connecting key.
    Redeem {
        secret: [u8; 32],
        info: Signed<MemberInfo>,
        /// The joining node's `MAX_MEMBERS`. A node built with a lower limit
        /// than the network's can't take part in it.
        max_members: u16,
    },
    /// Check on a join waiting for approvals.
    Status {
        proposal: cheesecloth_core::ProposalId,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JoinReply {
    /// The agreed state with the new member in it and a bounded seed of
    /// signed discovery entries. Normal synchronization supplies the rest.
    Joined {
        cluster_id: ClusterId,
        state: Box<Chosen>,
        /// The proof of `state`.
        cert: Box<Certificate>,
        soft: Vec<Signed<SoftState>>,
    },
    Pending {
        proposal: cheesecloth_core::ProposalId,
    },
    Rejected {
        reason: JoinRefusal,
    },
}

/// Why a member turned a join down, so the joiner can say so with a code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum JoinRefusal {
    /// The cluster refused the redemption, such as for an unknown invite.
    #[error("{0}")]
    Command(CommandError),
    /// The members rejected the join, or its proposal expired.
    #[error("the join was rejected or expired")]
    RejectedOrExpired,
    /// The joining node's build supports fewer members than the network may
    /// have. Nothing was submitted, so the invite is still valid.
    #[error(
        "the network may have {network} members, but the joining node supports at most \
         {joiner}: build it with a larger MAX_MEMBERS"
    )]
    TooManyMembers { network: u16, joiner: u16 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PunchMessage {
    /// From the designated initiator: "let's punch; you'll see me at
    /// `initiator`, I'll send to you at `responder`".
    Offer {
        id: u64,
        initiator: SocketAddr,
        responder: SocketAddr,
    },
    /// Delivered by a relay at the same moment the initiator is told: send
    /// the NAT opener now.
    Go { id: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PunchReply {
    Accepted,
    Refused(String),
    Done,
}
