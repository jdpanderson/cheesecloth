use super::*;
use crate::testing::{member_record, members_of, soft_entry};
use cheesecloth_core::{Identity, state::Permissions};

/// An agreed state with no members.
fn nobody() -> ClusterState {
    ClusterState::default()
}

/// Member records for `ids`, with `permissions`.
fn members<'a>(
    ids: impl IntoIterator<Item = &'a NodeId>,
    permissions: Permissions,
) -> BTreeMap<NodeId, Member> {
    ids.into_iter()
        .map(|id| (*id, member_record(*id, permissions)))
        .collect()
}

/// Every permission but relay.
const NO_RELAY: Permissions = Permissions {
    relay: false,
    ..Permissions::ALL
};

fn entry(id: &Identity, seq: u64) -> Signed<SoftState> {
    soft_entry(
        id,
        SoftState {
            seq,
            ..Default::default()
        },
    )
}

#[test]
fn only_newer_entries_from_members_merge() {
    let a = Identity::generate();
    let st = members_of([&a]);
    let mut t = SoftTable::default();
    assert!(t.merge(entry(&a, 10), &st));
    assert!(!t.merge(entry(&a, 10), &st), "same entry again");
    assert!(!t.merge(entry(&a, 5), &st), "older entry");
    assert!(t.merge(entry(&a, 11), &st));

    // Someone else's key can't publish a's entry.
    let b = Identity::generate();
    let forged = b.seal(
        Domain::SoftState,
        &SoftState {
            node: a.node_id(),
            seq: 99,
            ..Default::default()
        },
    );
    assert!(!t.merge(forged, &members_of([&a, &b])));
    assert_eq!(t.get(&a.node_id()).unwrap().seq, 11);
}

#[test]
fn entries_that_are_not_newer_are_dropped_before_their_signature_is_checked() {
    let a = Identity::generate();
    let members = members_of([&a]);
    let mut t = SoftTable::default();
    assert!(t.merge(entry(&a, 10), &members));
    // A copy, or an older entry, is dropped on its sequence number alone,
    // even with a broken signature.
    for seq in [10, 9] {
        let mut copy = entry(&a, seq);
        copy.sig = entry(&a, 11).sig;
        let st = postcard::from_bytes(&copy.body).unwrap();
        assert!(!t.is_newer(&st, true), "seq {seq}");
        assert!(!t.merge(copy, &members));
    }
    // A newer entry's signature is still checked.
    let mut forged = entry(&a, 12);
    forged.sig = entry(&a, 13).sig;
    let st = postcard::from_bytes(&forged.body).unwrap();
    assert!(t.is_newer(&st, true));
    assert!(!t.merge(forged, &members));
    assert_eq!(t.get(&a.node_id()).unwrap().seq, 10);

    // For a node that isn't a member, the parked entry counts.
    let b = Identity::generate();
    assert!(!t.merge(entry(&b, 20), &members));
    let parked = postcard::from_bytes(&entry(&b, 20).body).unwrap();
    assert!(!t.is_newer(&parked, false));
    assert!(
        t.is_newer(&parked, true),
        "a member's entry replaces a parked one"
    );
}

#[test]
fn entries_from_unknown_nodes_wait_for_membership() {
    let a = Identity::generate();
    let mut t = SoftTable::default();
    assert!(!t.merge(entry(&a, 10), &nobody()));
    assert!(t.get(&a.node_id()).is_none());
    assert!(t.retry_parked(&nobody()).is_empty());
    assert_eq!(t.retry_parked(&members_of([&a])).len(), 1);
    assert_eq!(t.get(&a.node_id()).unwrap().seq, 10);
    t.prune(|_| false);
    assert!(t.get(&a.node_id()).is_none());
}

/// Only a member's key is known, so a parked entry is checked when its node
/// becomes a member. One that fails then is dropped, and the node's next
/// entry is taken.
#[test]
fn a_parked_entry_is_checked_when_its_node_becomes_a_member() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let mut t = SoftTable::default();
    // An entry in a's name, signed by b.
    let mut forged = b.seal(
        Domain::SoftState,
        &SoftState {
            node: a.node_id(),
            seq: 99,
            ..Default::default()
        },
    );
    forged.signer = a.node_id();
    assert!(!t.merge(forged, &nobody()));
    assert!(
        !t.merge(entry(&a, 10), &nobody()),
        "not newer than the parked one"
    );
    let members = members_of([&a]);
    assert!(t.retry_parked(&members).is_empty());
    assert!(t.get(&a.node_id()).is_none());
    assert!(t.merge(entry(&a, 11), &members));
}

#[test]
fn only_live_nodes_count_as_connected() {
    let [relay, other_relay, member, liar, dead, site, joiner] =
        [(); 7].map(|()| Identity::generate());
    let me = NodeId([1; 32]);
    let connected = |id: &Identity, to: &[&Identity]| {
        let mut to: Vec<NodeId> = to.iter().map(|t| t.node_id()).collect();
        to.sort();
        soft_entry(
            id,
            SoftState {
                seq: 1,
                connected: to,
                ..Default::default()
            },
        )
    };
    let mut t = SoftTable::default();
    let st = members_of([&relay, &other_relay, &member, &liar, &dead]);
    // me - relay - other_relay - member: a member behind NAT at another
    // relay. Each link is listed at both ends. `joiner` has no entry yet,
    // so its link to `other_relay` is listed at one end only.
    for (id, to) in [
        (&relay, &[&other_relay, &liar][..]),
        (&other_relay, &[&member, &relay, &joiner]),
        (&member, &[&other_relay]),
        // `liar` is connected to `relay`, and says it is connected to
        // `dead` too.
        (&liar, &[&relay, &dead]),
        // `dead` stopped. Its last entry lists only `site`.
        (&dead, &[&site]),
    ] {
        assert!(t.merge(connected(id, to), &st));
    }

    let live = t.live(me, [relay.node_id()]);
    let expected = BTreeSet::from([
        me,
        relay.node_id(),
        other_relay.node_id(),
        member.node_id(),
        liar.node_id(),
    ]);
    assert_eq!(live, expected);

    // Cut off from everyone: only this node.
    assert_eq!(t.live(me, []), BTreeSet::from([me]));

    // A list out of order is refused, like one with repeats.
    let mut out_of_order = vec![relay.node_id(), dead.node_id()];
    out_of_order.sort();
    out_of_order.reverse();
    let entry = soft_entry(
        &liar,
        SoftState {
            seq: 2,
            connected: out_of_order,
            ..Default::default()
        },
    );
    assert!(!t.merge(entry, &st));
}

#[test]
fn the_state_is_fetched_from_a_live_node_with_the_newest_version() {
    let [dead, old, e, f] = [(); 4].map(|()| Identity::generate());
    let version = |id: &Identity, version| {
        soft_entry(
            id,
            SoftState {
                seq: 1,
                version,
                ..Default::default()
            },
        )
    };
    let mut t = SoftTable::default();
    let st = members_of([&dead, &old, &e, &f]);
    t.merge(version(&dead, 13), &st);
    t.merge(version(&old, 11), &st);
    t.merge(version(&e, 12), &st);
    t.merge(version(&f, 12), &st);
    let live = BTreeSet::from([old.node_id(), e.node_id(), f.node_id()]);
    let mut rng = rand::rng();

    // `dead` shows the highest version, but isn't live. Both live nodes
    // at version 12 are chosen, at random.
    let mut seen = BTreeSet::new();
    for _ in 0..100 {
        let (node, v) = t.fetch_source(&live, 11, &mut rng).unwrap();
        assert_eq!(v, 12);
        seen.insert(node);
    }
    assert_eq!(seen, BTreeSet::from([e.node_id(), f.node_id()]));

    // Nothing newer than ours among the live nodes.
    assert_eq!(t.fetch_source(&live, 12, &mut rng), None);
    assert_eq!(t.fetch_source(&BTreeSet::new(), 0, &mut rng), None);
}

#[test]
fn direct_observers_beat_port_mapped_ones() {
    let (direct, mapped, target) = (Identity::generate(), Identity::generate(), NodeId([7; 32]));
    let mut t = SoftTable::default();
    let obs = |id: &Identity, seq, via_mapping, port| {
        soft_entry(
            id,
            SoftState {
                seq,
                public: true,
                via_mapping,
                observed: vec![Observed {
                    node: target,
                    endpoint: SocketAddr::from(([203, 0, 113, 1], port)),
                }],
                ..Default::default()
            },
        )
    };
    let st = members_of([&direct, &mapped]);
    t.merge(obs(&direct, 1, false, 51820), &st);
    t.merge(obs(&mapped, 2, true, 49168), &st);
    let all = members(
        [direct.node_id(), mapped.node_id(), target].iter(),
        Permissions::ALL,
    );
    assert_eq!(t.observations(&all)[&target].port(), 51820);
}

#[test]
fn the_relay_role_needs_the_permission_and_an_announcement() {
    let id = NodeId([5; 32]);
    let announced = |relay| SoftState {
        node: id,
        relay,
        ..Default::default()
    };
    let mut member = member_record(id, Permissions::ALL);
    // The member record counts until the member publishes soft state.
    assert!(!relay_role(&member, None));
    member.info.relay = true;
    assert!(relay_role(&member, None));
    assert!(relay_role(&member, Some(&announced(true))));
    assert!(!relay_role(&member, Some(&announced(false))));
    // A member without the relay permission is never a relay, whatever it
    // says.
    member.permissions = NO_RELAY;
    assert!(!relay_role(&member, None));
    assert!(!relay_role(&member, Some(&announced(true))));
}

#[test]
fn members_without_the_relay_permission_report_no_endpoints_and_lead_no_seed() {
    // The friend is an admin and votes, but may not relay.
    let (friend, relay, target) = (Identity::generate(), Identity::generate(), NodeId([7; 32]));
    let mut t = SoftTable::default();
    let entry = |id: &Identity, port| {
        soft_entry(
            id,
            SoftState {
                seq: 1,
                public: true,
                relay: true,
                observed: vec![Observed {
                    node: target,
                    endpoint: SocketAddr::from(([203, 0, 113, 1], port)),
                }],
                ..Default::default()
            },
        )
    };
    let st = members_of([&friend, &relay]);
    t.merge(entry(&friend, 1111), &st);
    t.merge(entry(&relay, 2222), &st);
    let mut all = members([relay.node_id(), target].iter(), Permissions::ALL);
    all.extend(members([friend.node_id()].iter(), NO_RELAY));
    assert_eq!(t.observations(&all)[&target].port(), 2222);

    // Only the friend reports: nothing is trusted.
    all.remove(&relay.node_id());
    assert!(t.observations(&all).is_empty());

    // In the seed, the relay comes before the friend, though both say they
    // relay.
    all.extend(members([relay.node_id()].iter(), Permissions::ALL));
    let seed = t.seed(target, &all);
    assert_eq!(seed[0].signer, relay.node_id());
}

#[test]
fn failed_sources_back_off_without_blocking_lower_versions_and_recover() {
    let (bad, healthy) = (Identity::generate(), Identity::generate());
    let st = members_of([&bad, &healthy]);
    let mut table = SoftTable::default();
    for (id, version) in [(&bad, u64::MAX), (&healthy, 42)] {
        let signed = soft_entry(
            id,
            SoftState {
                seq: 1,
                version,
                ..Default::default()
            },
        );
        assert!(table.merge(signed, &st));
    }
    let live = BTreeSet::from([bad.node_id(), healthy.node_id()]);
    let now = Instant::now();
    let mut rng = rand::rng();
    assert_eq!(
        table.fetch_source_at(&live, 1, &mut rng, now).unwrap().0,
        bad.node_id()
    );
    table.fetched(bad.node_id(), false, now);
    assert_eq!(
        table.fetch_source_at(&live, 1, &mut rng, now).unwrap().0,
        healthy.node_id()
    );
    assert_eq!(
        table
            .fetch_source_at(&live, 1, &mut rng, now + Duration::from_secs(2))
            .unwrap()
            .0,
        bad.node_id()
    );
    table.fetched(bad.node_id(), true, now);
    assert_eq!(
        table.fetch_source_at(&live, 1, &mut rng, now).unwrap().0,
        bad.node_id()
    );
    table.fetched(bad.node_id(), false, now);
    table.prune(|id| *id != bad.node_id());
    assert!(table.fetch_failures.is_empty());
}

#[test]
fn dense_valid_tables_are_batched_without_losing_entries() {
    let targets: Vec<_> = (0..MAX_PEERS)
        .map(|i| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            NodeId(id)
        })
        .collect();
    let ids: Vec<_> = (0..20).map(|_| Identity::generate()).collect();
    let st = members_of(&ids);
    let mut table = SoftTable::default();
    for id in &ids {
        let mut state = SoftState {
            node: id.node_id(),
            seq: 1,
            connected: targets.clone(),
            observed: targets
                .iter()
                .map(|node| Observed {
                    node: *node,
                    endpoint: "[2001:db8::1]:51820".parse().unwrap(),
                })
                .collect(),
            ..Default::default()
        };
        state.bound();
        assert!(state.valid());
        let signed = id.seal(Domain::SoftState, &state);
        assert!(signed.body.len() < MAX_ENTRY_BYTES);
        assert!(table.merge(signed, &st));
    }
    let all = table.signed();
    assert!(postcard::to_stdvec(&all).unwrap().len() > 1 << 20);
    let batches = batches(&all);
    assert!(batches.len() > 1);
    let mut restored = SoftTable::default();
    for batch in batches {
        assert!(batch.len() <= MAX_BATCH_BYTES);
        assert!(batch.len() <= cheesecloth_net::MAX_PAYLOAD);
        for signed in postcard::from_bytes::<Vec<Signed<SoftState>>>(&batch).unwrap() {
            assert!(restored.merge(signed, &st));
        }
    }
    for state in table.all() {
        assert_eq!(restored.get(&state.node), Some(state));
    }
    let all_members = members(table.all().map(|s| &s.node), Permissions::ALL);
    let seed = table.seed(all[0].signer, &all_members);
    assert!(postcard::to_stdvec(&seed).unwrap().len() <= JOIN_SEED_BYTES);
}

#[test]
fn invalid_discovery_fields_are_rejected_before_parking() {
    let id = Identity::generate();
    let address = "192.0.2.1:51820".parse().unwrap();
    for state in [
        SoftState {
            connected: vec![id.node_id(); 2],
            ..Default::default()
        },
        SoftState {
            control_addrs: vec![address; 2],
            ..Default::default()
        },
        SoftState {
            observed: vec![
                Observed {
                    node: id.node_id(),
                    endpoint: address
                };
                2
            ],
            ..Default::default()
        },
        SoftState {
            wg_lan: (0..=MAX_ADDRESSES)
                .map(|i| SocketAddr::new(address.ip(), i as u16))
                .collect(),
            ..Default::default()
        },
    ] {
        let mut table = SoftTable::default();
        let signed = soft_entry(&id, SoftState { seq: 1, ..state });
        assert!(!table.merge(signed, &nobody()));
        assert!(table.parked.is_empty());
    }
}

#[test]
fn observation_index_preserves_mapping_freshness_and_self_exclusion() {
    let ids: Vec<_> = (0..5).map(|_| Identity::generate()).collect();
    let st = members_of(&ids);
    let mut table = SoftTable::default();
    for (i, id) in ids.iter().enumerate() {
        let signed = soft_entry(
            id,
            SoftState {
                seq: i as u64,
                public: i != 4,
                via_mapping: i == 3,
                observed: ids
                    .iter()
                    .map(|target| Observed {
                        node: target.node_id(),
                        endpoint: SocketAddr::from(([192, 0, 2, 1], i as u16)),
                    })
                    .collect(),
                ..Default::default()
            },
        );
        assert!(table.merge(signed, &st));
    }
    let nodes: Vec<NodeId> = ids.iter().map(Identity::node_id).collect();
    let all = members(&nodes, Permissions::ALL);
    let index = table.observations(&all);
    // Node 4 is not public, and node 3 is public only through a mapping, so
    // the newest of nodes 0 to 2 wins: node 2, or node 1 for node 2 itself.
    let ports: Vec<u16> = nodes.iter().map(|n| index[n].port()).collect();
    assert_eq!(ports, [2, 2, 1, 2, 2]);
}

#[test]
fn publication_time_alone_is_not_a_change() {
    let a = SoftState {
        seq: 1,
        ..Default::default()
    };
    let b = SoftState {
        seq: 2,
        ..Default::default()
    };
    assert!(a.same_as(&b));
    assert!(!a.same_as(&SoftState { public: true, ..b }));
}

#[test]
fn a_new_agreed_version_alone_can_be_ignored() {
    let a = SoftState::default();
    let newer = SoftState {
        seq: 2,
        version: 5,
        ..Default::default()
    };
    assert!(!a.same_as(&newer));
    assert!(a.same_apart_from_version(&newer));
    assert!(!a.same_apart_from_version(&SoftState {
        public: true,
        ..newer
    }));
}
