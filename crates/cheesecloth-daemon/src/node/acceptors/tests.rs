use super::*;
use cheesecloth_core::state::{Member, Permissions, Settings};

fn id(n: u8) -> NodeId {
    NodeId([n; 32])
}

fn set(v: &[u8]) -> BTreeSet<NodeId> {
    v.iter().map(|n| id(*n)).collect()
}

/// A state with `members` and the given `acceptors` setting. Only the
/// member IDs matter to `choose`.
fn state_of(members: &[u8], setting: u8) -> ClusterState {
    let mut st = ClusterState::default();
    let mut settings = Settings::new("100.64.0.0/24".parse().unwrap());
    settings.acceptors = setting;
    st.settings = Some(settings);
    for i in members {
        st.members.insert(id(*i), member(*i));
    }
    st
}

/// A state with members 1..=n and the given `acceptors` setting.
fn state(n: u8, setting: u8) -> ClusterState {
    state_of(&(1..=n).collect::<Vec<_>>(), setting)
}

fn member(i: u8) -> Member {
    crate::testing::member_record(id(i), Permissions::ALL)
}

const PRESENT: Candidate = Candidate {
    relay: false,
    present: true,
    absent: false,
};

#[test]
fn the_buffer_limit_is_the_reserve_of_a_full_relaxed_configuration() {
    let n = usize::from(MAX_ACCEPTORS);
    assert_eq!(
        usize::from(cheesecloth_core::state::MAX_BUFFER_NODES),
        n - pnyx::quorum(n, false)
    );
    // A protected configuration has a smaller reserve, so the largest
    // buffer keeps no configuration protected (see `configuration`).
    assert!(n - pnyx::quorum(n, true) < usize::from(cheesecloth_core::state::MAX_BUFFER_NODES));
}

/// A configuration of `acceptors` that is not protected.
fn relaxed(acceptors: BTreeSet<NodeId>) -> pnyx::Config<NodeId> {
    pnyx::Config {
        number: 1,
        protected: false,
        acceptors,
    }
}

/// A case of `choose`: from `current`, with `members` and the `acceptors`
/// setting, where `relays` are relays, `down` aren't present, and `absent`
/// have been gone long enough to be replaced.
#[derive(Default)]
struct Choice {
    what: &'static str,
    members: &'static [u8],
    setting: u8,
    current: &'static [u8],
    relays: &'static [u8],
    down: &'static [u8],
    absent: &'static [u8],
    chosen: &'static [u8],
}

#[test]
fn choose_keeps_present_voters_and_fills_up_to_the_setting() {
    let cases = [
        Choice {
            what: "grows to the target",
            members: &[1, 2, 3],
            setting: 3,
            current: &[1],
            chosen: &[1, 2, 3],
            ..Choice::default()
        },
        // Such as one that hasn't connected since its join was approved.
        Choice {
            what: "a member that isn't present isn't added",
            members: &[1, 2, 3],
            setting: 3,
            current: &[1],
            down: &[3],
            chosen: &[1, 2],
            ..Choice::default()
        },
        Choice {
            what: "a member is added once present",
            members: &[1, 2, 3],
            setting: 3,
            current: &[1, 2],
            chosen: &[1, 2, 3],
            ..Choice::default()
        },
        Choice {
            what: "two members are both acceptors",
            members: &[1, 2],
            setting: 3,
            current: &[1],
            chosen: &[1, 2],
            ..Choice::default()
        },
        Choice {
            what: "relays are added first",
            members: &[1, 2, 3, 4, 5],
            setting: 3,
            current: &[1],
            relays: &[4, 5],
            chosen: &[1, 4, 5],
            ..Choice::default()
        },
        Choice {
            what: "a removed acceptor is replaced",
            members: &[1, 2, 4],
            setting: 3,
            current: &[1, 2, 3],
            chosen: &[1, 2, 4],
            ..Choice::default()
        },
        Choice {
            what: "an absent acceptor is replaced by a present member",
            members: &[1, 2, 3, 4],
            setting: 3,
            current: &[1, 2, 3],
            down: &[2],
            absent: &[2],
            chosen: &[1, 3, 4],
            ..Choice::default()
        },
        Choice {
            what: "with no present member to replace it, the set shrinks",
            members: &[1, 2, 3, 4],
            setting: 3,
            current: &[1, 2, 3],
            down: &[2, 4],
            absent: &[2],
            chosen: &[1, 3],
            ..Choice::default()
        },
        Choice {
            what: "with no other member to replace it, the set shrinks",
            members: &[1, 2, 3],
            setting: 3,
            current: &[1, 2, 3],
            down: &[2],
            absent: &[2],
            chosen: &[1, 3],
            ..Choice::default()
        },
        Choice {
            what: "a lower setting shrinks the set to the relays",
            members: &[1, 2, 3, 4, 5],
            setting: 1,
            current: &[1, 2, 3],
            relays: &[3],
            chosen: &[3],
            ..Choice::default()
        },
        Choice {
            what: "with no member left, the set stays",
            members: &[],
            setting: 3,
            current: &[1],
            chosen: &[1],
            ..Choice::default()
        },
        // 1 left while 2 is down, but not yet absent.
        Choice {
            what: "an acceptor that is down but not absent stays",
            members: &[2, 3],
            setting: 3,
            current: &[1, 2, 3],
            down: &[2],
            chosen: &[2, 3],
            ..Choice::default()
        },
        Choice {
            what: "a lower setting keeps the present acceptors",
            members: &[1, 2, 3, 4, 5],
            setting: 3,
            current: &[1, 2, 3, 4, 5],
            down: &[1, 2],
            chosen: &[3, 4, 5],
            ..Choice::default()
        },
        Choice {
            what: "a relay that is down loses to a present member",
            members: &[1, 2, 3],
            setting: 1,
            current: &[1, 2, 3],
            relays: &[1],
            down: &[1],
            chosen: &[2],
            ..Choice::default()
        },
    ];
    for c in cases {
        let has = |list: &[u8], n: &NodeId| list.iter().any(|i| id(*i) == *n);
        let facts = |n: &NodeId| Candidate {
            relay: has(c.relays, n),
            present: !has(c.down, n),
            absent: has(c.absent, n),
        };
        let st = state_of(c.members, c.setting);
        assert_eq!(
            choose(&set(c.current), &st, facts),
            set(c.chosen),
            "{}",
            c.what
        );
    }
}

#[test]
fn only_members_with_the_vote_permission_vote() {
    // 4 and 5 are admin relays without the vote permission: they'd be
    // preferred if they could vote.
    let mut st = state(5, 7);
    for i in [4, 5] {
        st.members.get_mut(&id(i)).unwrap().permissions.vote = false;
    }
    let f = |n: &NodeId| Candidate {
        relay: n.0[0] >= 4,
        ..PRESENT
    };
    assert_eq!(choose(&set(&[1]), &st, f), set(&[1, 2, 3]));
    // An acceptor without the vote permission is replaced.
    assert_eq!(choose(&set(&[1, 4]), &st, f), set(&[1, 2, 3]));

    let base = super::super::Chosen::genesis(id(1), st.clone()).value;
    let three = configuration(&base, &st, set(&[1, 2, 3])).unwrap();
    check_set(&three, &base, &st).unwrap();
    let with_friend = configuration(&base, &st, set(&[1, 2, 4])).unwrap();
    assert!(check_set(&with_friend, &base, &st).is_err());
    // The count is checked against members with the vote permission only.
    let four = configuration(&base, &st, set(&[1, 2, 3, 4])).unwrap();
    assert!(check_set(&four, &base, &st).is_err());

    // With only members without it left, nobody can take over.
    st.members.remove(&id(2));
    st.members.remove(&id(3));
    st.members.remove(&id(1));
    assert_eq!(choose(&set(&[1]), &st, f), set(&[1]));
}

/// Present unless in `down`; never absent (not yet down for long).
fn down(down: &'static [u8]) -> impl Fn(&NodeId) -> Candidate {
    move |n| Candidate {
        present: !down.iter().any(|d| id(*d) == *n),
        ..PRESENT
    }
}

/// The live nodes among 1..=5: all but `down`.
fn live(down: &[u8]) -> BTreeSet<NodeId> {
    (1..=5).filter(|n| !down.contains(n)).map(id).collect()
}

#[test]
fn a_quorum_must_be_present() {
    let three = relaxed(set(&[1, 2, 3]));
    assert!(present_quorum(&three, &live(&[])));
    assert!(present_quorum(&three, &live(&[3])));
    assert!(!present_quorum(&three, &live(&[2, 3])));
    assert!(present_quorum(&relaxed(set(&[1])), &live(&[])));
    assert!(!present_quorum(&relaxed(set(&[1])), &live(&[1])));
    // Not enough present members to fill a set: the chosen set may lack
    // a present quorum, and the callers then refuse the change.
    let st = state(3, 3);
    let desired = choose(&three.acceptors, &st, down(&[2, 3]));
    assert!(!present_quorum(&relaxed(desired), &live(&[2, 3])));
}

#[test]
fn configuration_policy_and_strict_latch() {
    let mut st = state(7, 7);
    let mut base = super::super::Chosen::genesis(id(1), st.clone()).value;
    for (n, protected, votes) in [
        (1, false, 1),
        (2, false, 2),
        (3, false, 2),
        (4, true, 3),
        (5, true, 4),
        (6, true, 4),
        (7, true, 5),
    ] {
        let c = configuration(&base, &st, (1..=n).map(id).collect()).unwrap();
        assert_eq!((c.protected, c.quorum()), (protected, votes));
        check_set(&c, &base, &st).unwrap();
    }
    st.settings.as_mut().unwrap().strict_security = true;
    assert!(
        !configuration(&base, &st, set(&[1, 2, 3]))
            .unwrap()
            .protected
    );
    base.config = configuration(&base, &st, set(&[1, 2, 3, 4])).unwrap();
    assert!(configuration(&base, &st, set(&[1, 2, 3])).is_err());
    st.settings.as_mut().unwrap().strict_security = false;
    assert!(
        !configuration(&base, &st, set(&[1, 2, 3]))
            .unwrap()
            .protected
    );
    let mut forged = base.config.successor(set(&[1, 2, 3, 4]), false);
    assert!(check_set(&forged, &base, &st).is_err());
    forged.acceptors = set(&[9]);
    assert!(check_set(&forged, &base, &st).is_err());
}

#[test]
fn shrink_requires_the_installed_quorum_at_each_step() {
    let st = state(4, 7);
    let mut base = super::super::Chosen::genesis(id(1), st.clone()).value;
    base.config = configuration(&base, &st, set(&[1, 2, 3, 4])).unwrap();
    assert_eq!(base.config.quorum(), 3);
    assert!(2 < base.config.quorum(), "four directly to two must pause");
    let three = configuration(&base, &st, set(&[1, 2, 3])).unwrap();
    assert!(3 >= base.config.quorum());
    assert_eq!((three.protected, three.quorum()), (false, 2));
    base.config = three;
    let two = configuration(&base, &st, set(&[1, 2])).unwrap();
    assert!(2 >= base.config.quorum());
    assert_eq!((two.protected, two.quorum()), (false, 2));
    assert!(1 < two.quorum(), "two directly to one must pause");
}

#[test]
fn buffer_absorbs_two_outages_without_changing_five_voters() {
    let mut st = state(5, 7);
    st.settings.as_mut().unwrap().buffer_nodes = 2;
    let base = super::super::Chosen::genesis(id(1), st.clone()).value;
    let current = set(&[1, 2, 3, 4, 5]);
    let config = configuration(&base, &st, current.clone()).unwrap();
    assert!(!config.protected);
    assert_eq!(config.quorum(), 3);
    assert_eq!(
        choose(&current, &st, |n| Candidate {
            present: n.0[0] <= 3,
            absent: n.0[0] > 3,
            ..PRESENT
        }),
        current
    );
}
