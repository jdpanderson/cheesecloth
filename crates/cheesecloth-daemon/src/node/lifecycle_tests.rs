use super::*;
use crate::{RelayMode, testing};
use cheesecloth_core::state::Permissions;

#[tokio::test]
async fn a_queued_invite_cannot_write_after_leave_and_reinitialization() {
    let (daemon, _dir) = testing::daemon("lifetime", RelayMode::Never).await;
    daemon.init(None).await.unwrap();
    let old = daemon.node().unwrap();
    let blocker = old.proposer.lock().await;
    let invite = daemon.invite(Permissions::ALL);
    tokio::pin!(invite);
    assert!(futures_util::poll!(&mut invite).is_pending());
    // The caller need not poll the cancelled invite for leave to finish.
    daemon.leave(false).await.unwrap();
    daemon.init(None).await.unwrap();
    let new = daemon.node().unwrap();
    assert_ne!(old.cluster_id, new.cluster_id);
    drop(blocker);
    assert!(invite.await.unwrap_err().to_string().contains("stopping"));
    let fetch = crate::proto::FetchRequest {
        from_config: 0,
        held: [0; 32],
    };
    assert!(
        old.handle(old.me, svc::Fetch::ID, postcard::to_stdvec(&fetch).unwrap())
            .await
            .is_err()
    );
    daemon.invite(Permissions::ALL).await.unwrap();
    let saved = testing::saved_acceptor(&daemon.files);
    assert_eq!(
        daemon.files.load_cluster().unwrap().unwrap().cluster_id,
        new.cluster_id
    );
    assert_eq!(
        saved.learned().unwrap().state().cluster_id,
        Some(new.cluster_id)
    );
    daemon.shutdown().await;
}

#[tokio::test]
async fn a_node_without_acceptor_state_does_not_start_and_creates_none() {
    let h = testing::harness(RelayMode::Never, &[]).await;
    let files = &h.node.files;
    pnyx::store::remove(&files.acceptor()).unwrap();
    let e = format!("{:#}", h.restart(None).err().expect("there is no state"));
    assert!(e.contains("older version of cheesecloth"), "{e}");
    assert!(!testing::has_acceptor(files));
}

#[tokio::test]
async fn an_unreadable_acceptor_state_is_explained() {
    let h = testing::harness(RelayMode::Never, &[]).await;
    // As if written by an older version, in another format.
    for file in ["acceptor.0", "acceptor.1"] {
        std::fs::write(h.node.files.dir.join(file), [0xff; 40]).unwrap();
    }
    let e = format!(
        "{:#}",
        h.restart(None).err().expect("the state can't be read")
    );
    assert!(e.contains("older version of cheesecloth"), "{e}");
    assert!(e.contains("delete cluster.json, acceptor.*"), "{e}");
}

#[tokio::test]
async fn departed_nodes_and_stopped_daemons_release_their_owners() {
    let (daemon, _dir) = testing::daemon("ownership", RelayMode::Never).await;
    for _ in 0..3 {
        daemon.init(None).await.unwrap();
        let old = Arc::downgrade(&daemon.node().unwrap());
        daemon.leave(false).await.unwrap();
        assert!(old.upgrade().is_none());
    }
    let weak = Arc::downgrade(&daemon);
    daemon.shutdown().await;
    drop(daemon);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn startup_rejects_a_cluster_header_from_another_membership() {
    let h = testing::harness(RelayMode::Never, &[]).await;
    let result = h.restart(Some(ClusterId([9; 32])));
    assert!(result.err().unwrap().to_string().contains("does not match"));
}

#[tokio::test]
async fn oversized_or_duplicate_discovery_entries_cannot_poison_admission() {
    let h = testing::harness(RelayMode::Never, &[false, false]).await;
    for p in &h.peers {
        for count in [2, 25_000] {
            let signed = testing::soft_entry(
                &p.identity,
                SoftState {
                    seq: 1,
                    connected: vec![h.node.me; count],
                    ..Default::default()
                },
            );
            let body = postcard::to_stdvec(&vec![signed]).unwrap();
            assert!(body.len() < (1 << 20));
            h.node.merge_soft(p.id(), &body);
            assert!(h.node.soft.lock().get(&p.id()).is_none());
        }
    }
    let reply = h
        .node
        .join_request(
            h.node.me,
            JoinMessage::Status {
                proposal: Default::default(),
            },
        )
        .await
        .unwrap();
    assert!(postcard::to_stdvec(&reply).unwrap().len() < cheesecloth_net::MAX_PAYLOAD);
}

#[tokio::test]
async fn a_successful_fetch_without_verified_progress_backs_off_the_source() {
    let (daemon, _dir) = testing::daemon("fetch-progress", RelayMode::Never).await;
    daemon.init(None).await.unwrap();
    let node = daemon.node().unwrap();
    node.lifetime.stop_tasks().await;
    let agreed = node.agreed();
    assert!(node.soft.lock().merge(
        testing::soft_entry(
            &node.identity,
            SoftState {
                seq: u64::MAX,
                version: u64::MAX,
                ..Default::default()
            }
        ),
        agreed.state()
    ));
    node.fetch_from(node.me, u64::MAX);
    testing::within(async {
        while node.fetching.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        node.soft
            .lock()
            .fetch_source(
                &std::collections::BTreeSet::from([node.me]),
                node.agreed().value.version,
                &mut rand::rng()
            )
            .is_none()
    );
    daemon.shutdown().await;
}
