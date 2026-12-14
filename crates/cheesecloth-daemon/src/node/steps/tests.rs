use std::sync::Arc;

use cheesecloth_core::ClusterId;
use pnyx::Config;

use super::*;
use crate::node::proof::{Certificate, Header};

/// A first state, and `n` states after it, each one step on.
fn states(n: usize) -> Vec<ClusterState> {
    let mut all = vec![ClusterState {
        now_ms: 1,
        ..Default::default()
    }];
    for _ in 0..n {
        let next = all.last().unwrap().reconfigured();
        all.push(next);
    }
    all
}

/// A log of the steps from `states[0]` on, as a node that learned them
/// all keeps it.
fn log_of(states: &[ClusterState]) -> Mutex<StepLog> {
    let mut log = StepLog::default();
    for pair in states.windows(2) {
        log.record(&pair[0].hash(), &pair[1].hash(), pair[1].step.as_ref());
    }
    Mutex::new(log)
}

fn steps_of(states: &[ClusterState]) -> Vec<Step> {
    states.iter().map(|s| s.step.clone().unwrap()).collect()
}

fn encoder<'a>(reference: &ClusterState, log: &'a Mutex<StepLog>) -> Encoder<'a> {
    Encoder {
        reference: reference.hash(),
        log,
    }
}

#[test]
fn the_log_gives_the_steps_it_holds_between_two_states() {
    let s = states(3);
    let log = log_of(&s).into_inner();
    let last = s[3].step.as_ref().unwrap();
    let all = usize::MAX;
    assert_eq!(log.chain(&s[0].hash(), last, all), Some(steps_of(&s[1..])));
    assert_eq!(log.chain(&s[1].hash(), last, all), Some(steps_of(&s[2..])));
    let middle = s[2].step.as_ref().unwrap();
    assert_eq!(
        log.chain(&s[0].hash(), middle, all),
        Some(steps_of(&s[1..3]))
    );
    // Not from a state it doesn't know, nor back to an older state.
    assert_eq!(log.chain(&[9; 32], last, all), None);
    assert_eq!(log.chain(&s[2].hash(), middle, all), None);
    // Not past the size limit.
    assert_eq!(log.chain(&s[0].hash(), last, 10), None);

    // It keeps only steps that follow on.
    let s = states(3);
    let mut log = log_of(&s[..3]).into_inner();
    // The opening of a configuration is the same state: nothing changes.
    log.record(&s[2].hash(), &s[2].hash(), s[2].step.as_ref());
    let last = s[2].step.as_ref().unwrap();
    assert!(log.chain(&s[0].hash(), last, usize::MAX).is_some());

    // A node that missed a step can't give the steps before it.
    log.record(&s[1].hash(), &s[3].hash(), s[3].step.as_ref());
    let last = s[3].step.as_ref().unwrap();
    assert_eq!(log.chain(&s[0].hash(), last, usize::MAX), None);
    assert_eq!(
        log.chain(&s[2].hash(), last, usize::MAX),
        Some(steps_of(&s[3..]))
    );

    // A state with no step leaves nothing to give.
    log.record(&s[3].hash(), &[1; 32], None);
    assert_eq!(log.chain(&s[2].hash(), last, usize::MAX), None);

    // It keeps the latest steps.
    let s = states(MAX_STEPS + 2);
    let log = log_of(&s).into_inner();
    let last = s.last().unwrap().step.as_ref().unwrap();
    assert_eq!(log.chain(&s[1].hash(), last, usize::MAX), None);
    let kept = log.chain(&s[2].hash(), last, usize::MAX).unwrap();
    assert_eq!(kept.len(), MAX_STEPS);
}

#[test]
fn a_state_is_sent_and_taken_only_as_the_steps_from_the_reference_state() {
    let s = states(3);
    let log = log_of(&s);
    let decoder = Decoder { reference: &s[1] };
    let send = |st: &ClusterState| encoder(&s[1], &log).state(st, &st.hash());

    let cases = [
        (&s[1], Some(0)),
        (&s[2], Some(1)),
        // Through the log.
        (&s[3], Some(2)),
        // Older than the reference state: no steps lead to it.
        (&s[0], None),
    ];
    for (st, steps) in cases {
        let wire = send(st);
        match (&wire, steps) {
            (WireState::Steps(sent), Some(n)) => assert_eq!(sent.len(), n),
            (WireState::Full(_), None) => {}
            _ => panic!("{wire:?} for {steps:?} steps"),
        }
        assert_eq!(decoder.state(wire).unwrap(), *st);
    }

    // Without a log, only the next state is a step away.
    let empty = Mutex::default();
    assert!(matches!(
        encoder(&s[1], &empty).state(&s[3], &s[3].hash()),
        WireState::Full(_)
    ));

    // Steps that are not from the reference state are refused, as are too
    // many steps.
    let s = states(MAX_STEPS + 1);
    let decoder = Decoder { reference: &s[0] };
    let e = decoder
        .state(WireState::Steps(steps_of(&s[2..3])))
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("made from another state"),
        "{e:#}"
    );
    let e = decoder
        .state(WireState::Steps(steps_of(&s[1..])))
        .unwrap_err();
    assert!(e.to_string().contains("more than"), "{e}");
}

#[test]
fn a_receiver_finds_the_reference_state_if_it_holds_it() {
    let s = states(1);
    let value = pnyx::Agreed {
        version: 1,
        config: Config {
            protected: false,
            number: 0,
            acceptors: Default::default(),
        },
        next: None,
        value: s[1].clone(),
    };
    let learned = Learned {
        cert: Arc::new(Certificate {
            verified: false,
            header: Header::of(ClusterId([7; 32]), &value),
            ballot: crate::testing::ballot(1, NodeId([1; 32])),
            sigs: Default::default(),
        }),
        chosen: Arc::new(pnyx::Chosen {
            value,
            ballot: None,
        }),
    };
    let held = Reference::Held(s[1].hash()).resolve(&learned).unwrap();
    assert_eq!((&*held.state, held.hash), (&s[1], s[1].hash()));
    assert!(Reference::Held(s[0].hash()).resolve(&learned).is_none());
    let sent = Reference::Sent(Box::new(s[0].clone()))
        .resolve(&learned)
        .unwrap();
    assert_eq!((&*sent.state, sent.hash), (&s[0], s[0].hash()));
}

#[test]
fn the_states_in_an_answer_are_sent_as_steps() {
    let s = states(2);
    let log = log_of(&s);
    let value = pnyx::Agreed {
        version: 2,
        config: Config {
            protected: false,
            number: 0,
            acceptors: Default::default(),
        },
        next: None,
        value: s[2].clone(),
    };
    let ballot = crate::testing::ballot(1, NodeId([1; 32]));
    // Real answers carry the hash of their state in a certificate.
    let cert = Certificate {
        verified: false,
        header: Header::of(ClusterId([7; 32]), &value),
        ballot: ballot.clone(),
        sigs: Default::default(),
    };
    let promise = PaxosAnswer {
        promise: None,
        reply: Reply::Promise {
            config: 0,
            ballot: ballot.clone(),
            accepted: Some((ballot.clone(), Some(value.clone()))),
        },
        share: Some(cert.clone()),
        stale_proof: None,
    };
    let stale = PaxosAnswer {
        promise: None,
        reply: Reply::Stale {
            learned: pnyx::Chosen {
                value,
                ballot: Some(ballot),
            },
        },
        share: None,
        stale_proof: Some((cert, Vec::new())),
    };
    let decoder = Decoder { reference: &s[1] };
    for answer in [promise, stale] {
        let reply = answer.reply.clone();
        let wire = encoder(&s[1], &log).paxos_answer(answer);
        let sent = match &wire.reply {
            Reply::Promise {
                accepted: Some((_, Some(v))),
                ..
            } => &v.value,
            Reply::Stale { learned } => learned.state(),
            other => panic!("{other:?}"),
        };
        assert_eq!(*sent, WireState::Steps(steps_of(&s[2..])));
        assert_eq!(decoder.paxos_answer(wire).unwrap().reply, reply);
    }
}

/// Steps are sent only while they are no larger than the state may be in
/// the network, whatever this build's limit. A node of a build with a
/// larger limit then sends no message that others can't take.
#[test]
fn steps_are_sent_only_while_they_fit_the_networks_state_limit() {
    use cheesecloth_core::state::Request;

    use crate::testing::{create_invite, signed};
    let id = cheesecloth_core::Identity::generate();
    // Four steps of a signed command each, about 3.5 KiB.
    let after = |first: ClusterState| {
        let mut all = vec![first];
        for i in 0..4u8 {
            let prev = all.last().unwrap();
            let command = signed(&id, None, create_invite([i; 32]));
            let mut next = prev.clone();
            next.record_step(prev, Some(Request::new(1, prev, command)));
            all.push(next);
        }
        all
    };
    let first = ClusterState {
        now_ms: 1,
        ..Default::default()
    };
    // A network of at most one member may have a state of 10 KiB.
    let small = ClusterState {
        settings: Some(cheesecloth_core::state::Settings {
            max_members: 1,
            ..cheesecloth_core::state::Settings::new("100.64.0.0/24".parse().unwrap())
        }),
        ..first.clone()
    };
    for (s, four_as_steps) in [(after(first), true), (after(small), false)] {
        let log = log_of(&s);
        let send = |st: &ClusterState| encoder(&s[0], &log).state(st, &st.hash());
        assert!(matches!(send(&s[2]), WireState::Steps(steps) if steps.len() == 2));
        let four = send(&s[4]);
        assert_eq!(matches!(four, WireState::Steps(_)), four_as_steps);
    }
}
