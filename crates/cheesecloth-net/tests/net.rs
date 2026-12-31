//! Control-plane tests over real QUIC on localhost.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use cheesecloth_core::{ClusterId, Identity, NodeId, PublicKey, token::TokenPeer};
use cheesecloth_net::{BoxFuture, Directory, Handler, Net, NetOptions, raw};

const T: Duration = Duration::from_secs(5);
/// A dial on localhost connects in milliseconds. Dials to dead addresses
/// wait this long.
const DIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// The cluster every test runs in.
const CLUSTER: ClusterId = ClusterId([42; 32]);

#[derive(Default)]
struct Dir {
    cluster: Option<ClusterId>,
    members: Mutex<HashSet<NodeId>>,
    /// The key of every node made by `node_with`.
    keys: Mutex<HashMap<NodeId, PublicKey>>,
    addrs: Mutex<HashMap<NodeId, SocketAddr>>,
    /// Nodes that can't be dialled directly (as if behind NAT).
    hidden: Mutex<HashSet<NodeId>>,
    relays: Mutex<Vec<NodeId>>,
    /// Local refusal, even when senders still list the node as a relay.
    disabled_relays: Mutex<HashSet<NodeId>>,
}

impl Directory for Dir {
    fn cluster_id(&self) -> Option<ClusterId> {
        self.cluster
    }
    fn is_member(&self, node: &NodeId) -> bool {
        self.members.lock().unwrap().contains(node)
    }
    fn member_key(&self, node: &NodeId) -> Option<PublicKey> {
        if !self.is_member(node) {
            return None;
        }
        self.keys.lock().unwrap().get(node).cloned()
    }
    fn is_relay(&self, node: &NodeId) -> bool {
        self.relays.lock().unwrap().contains(node)
            && !self.disabled_relays.lock().unwrap().contains(node)
    }
    fn dial_addrs(&self, node: &NodeId) -> Vec<SocketAddr> {
        if self.hidden.lock().unwrap().contains(node) {
            return vec![];
        }
        self.addrs
            .lock()
            .unwrap()
            .get(node)
            .copied()
            .into_iter()
            .collect()
    }
    fn forwarders(&self, _node: &NodeId) -> Vec<NodeId> {
        self.relays.lock().unwrap().clone()
    }
}

struct Echo {
    me: NodeId,
    states: Mutex<Vec<(NodeId, Vec<u8>)>>,
    /// The members whose connections came up.
    connected: Mutex<Vec<NodeId>>,
    /// Service 97 counts its calls here, then drops the caller's connection
    /// before answering (a lost answer). Service 95 never answers.
    runs: std::sync::atomic::AtomicUsize,
    /// Service 94 counts its calls here, then never answers. Service 93
    /// answers with 100 KiB.
    waiting: std::sync::atomic::AtomicUsize,
    net: Mutex<Option<Net>>,
}

impl Handler for Echo {
    fn request(
        &self,
        from: NodeId,
        service: u8,
        body: Vec<u8>,
    ) -> BoxFuture<Result<Vec<u8>, String>> {
        let me = self.me;
        if service == 97 {
            self.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let net = self.net.lock().unwrap().clone();
            return Box::pin(async move {
                if let Some(net) = net {
                    net.disconnect(&from);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(b"too late".to_vec())
            });
        }
        if service == 94 {
            self.waiting
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(async move {
            if service == 95 || service == 94 {
                return std::future::pending().await;
            }
            if service == 96 {
                // Longer than a message may be, with all its framing.
                return Ok(vec![0; cheesecloth_net::MAX_PAYLOAD + (8 << 10)]);
            }
            if service == 99 {
                return Err("refused".into());
            }
            if service == 93 {
                return Ok(vec![0; 100 << 10]);
            }
            Ok(format!(
                "{} from {} svc {}: {}",
                me.short(),
                from.short(),
                service,
                String::from_utf8_lossy(&body)
            )
            .into_bytes())
        })
    }
    /// As a relay, passes on at most 1 KiB for service 92.
    fn may_relay(&self, _from: NodeId, service: u8, len: usize) -> Result<(), String> {
        if service == 92 && len > 1024 {
            return Err("too much for service 92".into());
        }
        Ok(())
    }
    fn join(&self, from: NodeId, body: Vec<u8>) -> BoxFuture<Result<Vec<u8>, String>> {
        Box::pin(async move {
            if body == b"slow" {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok([b"welcome ".as_slice(), &from.0[..2], &body].concat())
        })
    }
    fn state(&self, from: NodeId, body: Vec<u8>) {
        self.states.lock().unwrap().push((from, body));
    }
    fn connected(&self, peer: NodeId) {
        self.connected.lock().unwrap().push(peer);
    }
}

struct Node {
    id: NodeId,
    net: Net,
    handler: Arc<Echo>,
}

fn node(dir: &Arc<Dir>) -> Node {
    node_with(dir, options())
}

/// Options for a node on localhost.
fn options() -> NetOptions {
    let mut opts = NetOptions::new("127.0.0.1:0".parse().unwrap());
    opts.dial_timeout = DIAL_TIMEOUT;
    opts
}

fn node_with(dir: &Arc<Dir>, opts: NetOptions) -> Node {
    let identity = Arc::new(Identity::generate());
    let id = identity.node_id();
    dir.keys
        .lock()
        .unwrap()
        .insert(id, identity.public_key().clone());
    let bound = Net::bind(opts, identity).unwrap();
    let handler = Arc::new(Echo {
        me: id,
        states: Mutex::default(),
        connected: Mutex::default(),
        runs: Default::default(),
        waiting: Default::default(),
        net: Mutex::new(None),
    });
    let net = bound.start(dir.clone(), handler.clone());
    *handler.net.lock().unwrap() = Some(net.clone());
    dir.addrs
        .lock()
        .unwrap()
        .insert(id, net.local_addr().unwrap());
    Node { id, net, handler }
}

fn cluster() -> Arc<Dir> {
    Arc::new(Dir {
        cluster: Some(CLUSTER),
        ..Default::default()
    })
}

/// A cluster of `N` nodes, all members.
fn members<const N: usize>() -> (Arc<Dir>, [Node; N]) {
    let dir = cluster();
    let nodes = std::array::from_fn(|_| node(&dir));
    dir.members
        .lock()
        .unwrap()
        .extend(nodes.iter().map(|n| n.id));
    (dir, nodes)
}

/// A relay and two members that can't dial each other (as if behind NAT),
/// both connected to the relay.
async fn relayed() -> (Arc<Dir>, Node, Node, Node) {
    let (dir, [relay, n1, n2]) = members();
    dir.relays.lock().unwrap().push(relay.id);
    dir.hidden.lock().unwrap().extend([n1.id, n2.id]);
    n1.net.connect(relay.id).await.unwrap();
    n2.net.connect(relay.id).await.unwrap();
    (dir, relay, n1, n2)
}

/// `n` as an invite token lists it.
fn peer_of(n: &Node) -> TokenPeer {
    TokenPeer {
        node_id: n.id,
        addrs: vec![n.net.local_addr().unwrap()],
    }
}

/// Waits up to 5 s for `conn` to be closed.
async fn assert_closed(conn: &quinn::Connection, what: &str) {
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    assert!(closed.is_ok(), "{what}");
}

/// Checks that `conn` is still open after half a second.
async fn assert_kept(conn: &quinn::Connection, what: &str) {
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(conn.close_reason().is_none(), "{what}");
}

#[tokio::test]
async fn direct_request_between_members() {
    let (_dir, [a, b]) = members();
    assert!(a.net.clock_offsets().is_empty());
    let r = a.net.request(b.id, 7, b"hi".to_vec(), T).await.unwrap();
    assert_eq!(
        String::from_utf8(r).unwrap(),
        format!("{} from {} svc 7: hi", b.id.short(), a.id.short())
    );
    // b saw a's clock in the request header; a saw b's in the response.
    for (net, peer) in [(&a.net, b.id), (&b.net, a.id)] {
        let offsets = net.clock_offsets();
        assert_eq!(offsets.len(), 1);
        assert_eq!(offsets[0].0, peer);
        assert!(
            offsets[0].1.abs() < 1000,
            "same machine, same clock: {offsets:?}"
        );
    }
    // The connection is reused in the other direction.
    assert!(b.net.is_connected(&a.id));
    let r = b.net.request(a.id, 1, b"back".to_vec(), T).await.unwrap();
    assert!(String::from_utf8(r).unwrap().ends_with("back"));
    // Remote errors come back as errors.
    let e = a.net.request(b.id, 99, vec![], T).await.unwrap_err();
    assert!(e.to_string().contains("refused"), "{e:#}");
    // So does a request that isn't answered in time.
    let e = a
        .net
        .request(b.id, 95, vec![], Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("timed out"), "{e:#}");
}

#[tokio::test]
async fn a_non_member_can_only_join() {
    use cheesecloth_net::CallError;
    let (dir, [a]) = members();
    let outsider = node(&dir);
    let peer = peer_of(&a);
    // First, while the outsider has no connection to `a` to reuse: an
    // error says whether the request was sent.
    let dead = TokenPeer {
        node_id: a.id,
        addrs: vec!["127.0.0.1:9".parse().unwrap()],
    };
    let e = outsider.net.join(CLUSTER, &dead, b"x").await.unwrap_err();
    assert!(matches!(e, CallError::NotSent(_)), "{e:#}");
    // The member's key is pinned.
    let wrong = TokenPeer {
        node_id: NodeId([3; 32]),
        addrs: peer.addrs.clone(),
    };
    assert!(outsider.net.join(CLUSTER, &wrong, b"x").await.is_err());

    let r = outsider.net.join(CLUSTER, &peer, b"please").await.unwrap();
    assert!(r.starts_with(b"welcome "));
    assert!(outsider.net.join(CLUSTER, &peer, &[0; 1000]).await.is_ok());
    let big = outsider.net.join(CLUSTER, &peer, &vec![0; 1 << 20]).await;
    assert!(big.is_err(), "a 1 MiB join request must be refused");
    // Wrong cluster ID is refused even for joins.
    let e = outsider
        .net
        .join(ClusterId([1; 32]), &peer, b"x")
        .await
        .unwrap_err();
    assert!(
        matches!(e, CallError::Remote(ref m) if m.contains("wrong cluster")),
        "{e:#}"
    );
    // Any other request is refused.
    let e = outsider.net.request(a.id, 1, vec![], T).await.unwrap_err();
    assert!(e.to_string().contains("not a member"), "{e:#}");
}

#[tokio::test]
async fn forwarding_through_a_relay() {
    let (_dir, relay, n1, n2) = relayed().await;
    let r = n1
        .net
        .request(n2.id, 5, b"via relay".to_vec(), T)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8(r).unwrap(),
        format!("{} from {} svc 5: via relay", n2.id.short(), n1.id.short())
    );
    assert!(!n1.net.is_connected(&n2.id));
    // The relay passes on the destination's refusal.
    let e = n1.net.request(n2.id, 99, vec![], T).await.unwrap_err();
    assert!(e.to_string().contains("refused"), "{e:#}");
    // Service 97 drops n1's connection to n2 (there is none) and answers
    // late, but through a relay the answer still arrives.
    let r = n1.net.request(n2.id, 97, vec![], T).await.unwrap();
    assert_eq!(r, b"too late");

    // Synchronized forwarding returns without the destination's response.
    let r = n2
        .net
        .forward_via(relay.id, n1.id, 5, b"go".to_vec(), true)
        .await
        .unwrap();
    assert!(r.is_none());
    // A relay refuses to forward a message to its sender.
    for synchronized in [false, true] {
        let error = n1
            .net
            .forward_via(relay.id, n1.id, 5, b"me".to_vec(), synchronized)
            .await
            .unwrap_err();
        assert!(
            matches!(error, cheesecloth_net::CallError::NotSent(_)),
            "{error:#}"
        );
        assert!(format!("{error:#}").contains("to its sender"), "{error:#}");
    }
}

/// A member counts as seen alive (see `Net::confirmed`) while this node
/// has a connection to it, and for a while after it answers a request sent
/// through a relay. A refusal that the relay passes on isn't signed by the
/// member, so it doesn't count.
#[tokio::test]
async fn a_signed_answer_through_a_relay_shows_the_member_is_alive() {
    let (_dir, relay, n1, n2) = relayed().await;
    assert_eq!(n1.net.confirmed(T), BTreeSet::from([relay.id]));
    // The relay takes in the connections a moment later.
    settles_at(|| relay.net.confirmed(T).len(), 2).await;
    assert_eq!(relay.net.confirmed(T), BTreeSet::from([n1.id, n2.id]));

    let refused = n1.net.request(n2.id, 99, Vec::new(), T).await;
    assert!(refused.unwrap_err().to_string().contains("refused"));
    assert_eq!(n1.net.confirmed(T), BTreeSet::from([relay.id]));

    n1.net.request(n2.id, 5, b"hi".to_vec(), T).await.unwrap();
    assert!(!n1.net.is_connected(&n2.id));
    assert_eq!(n1.net.confirmed(T), BTreeSet::from([relay.id, n2.id]));
    // The answer shows only that n2 was alive after the request was sent.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let within = Duration::from_millis(100);
    assert_eq!(n1.net.confirmed(within), BTreeSet::from([relay.id]));
}

#[tokio::test]
async fn a_disabled_relay_refuses_both_forwarding_modes_before_delivery() {
    let (dir, [disabled, relay, n1, n2]) = members();
    // The sender has a stale advertisement, with the disabled relay first.
    dir.relays.lock().unwrap().extend([disabled.id, relay.id]);
    dir.disabled_relays.lock().unwrap().insert(disabled.id);
    dir.hidden.lock().unwrap().extend([n1.id, n2.id]);
    for via in [&disabled, &relay] {
        n1.net.connect(via.id).await.unwrap();
        n2.net.connect(via.id).await.unwrap();
    }
    for synchronized in [false, true] {
        let error = n1
            .net
            .forward_via(disabled.id, n2.id, 97, vec![], synchronized)
            .await
            .unwrap_err();
        assert!(
            matches!(error, cheesecloth_net::CallError::NotSent(_)),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("relaying is disabled"),
            "{error:#}"
        );
    }
    assert_eq!(n2.handler.runs.load(std::sync::atomic::Ordering::SeqCst), 0);
    // It still serves requests addressed to itself.
    let direct = n1
        .net
        .request(disabled.id, 5, b"direct".to_vec(), T)
        .await
        .unwrap();
    assert!(
        String::from_utf8(direct)
            .unwrap()
            .ends_with("svc 5: direct")
    );
    // Refusal allows the sender to retry another relay without duplicate work.
    let answer = n1.net.request(n2.id, 97, vec![], T).await.unwrap();
    assert_eq!(answer, b"too late");
    assert_eq!(n2.handler.runs.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!n1.net.is_connected(&n2.id));
}

#[tokio::test]
async fn a_relay_passes_on_only_what_its_handler_allows() {
    let (_dir, relay, n1, n2) = relayed().await;
    n1.net.request(n2.id, 92, vec![0; 1024], T).await.unwrap();
    let e = n1
        .net
        .request(n2.id, 92, vec![0; 1025], T)
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("too much for service 92"),
        "{e:#}"
    );
    // The limit is for what it relays, not for requests to itself.
    n1.net
        .request(relay.id, 92, vec![0; 1025], T)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_request_that_times_out_may_have_arrived() {
    use cheesecloth_net::CallError;
    let (_dir, [a, b]) = members();
    let e = a
        .net
        .request(b.id, 95, vec![], Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(
        matches!(e.downcast_ref(), Some(CallError::Lost(_))),
        "{e:#}"
    );
}

#[tokio::test]
async fn soft_state_is_pushed_on_live_connections() {
    let (_dir, [a, b]) = members();
    let e = a.net.push_state(b.id, b"x").await.unwrap_err();
    assert!(e.to_string().contains("not connected"), "{e:#}");
    a.net.connect(b.id).await.unwrap();
    a.net.push_state(b.id, b"state").await.unwrap();
    for _ in 0..50 {
        if !b.handler.states.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        b.handler.states.lock().unwrap()[0],
        (a.id, b"state".to_vec())
    );
}

#[tokio::test]
async fn soft_state_pushes_are_limited_to_one_batch() {
    let (dir, [b]) = members();
    let too_big = vec![0; cheesecloth_net::MAX_STATE_PAYLOAD + 1];
    // `push_state` refuses to send one (see
    // `payload_budgets_include_framing_and_oversized_replies_return_errors`).
    // A member that sends one anyway is not heard.
    let id = Arc::new(Identity::generate());
    dir.members.lock().unwrap().insert(id.node_id());
    let conn = raw_connect(&b, &id).await;
    for body in [&too_big[..], b"fits"] {
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&raw::header(2, &CLUSTER)).await.unwrap();
        send.write_all(body).await.unwrap();
        send.finish().unwrap();
    }
    let states = || b.handler.states.lock().unwrap().clone();
    for _ in 0..100 {
        if !states().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(states(), vec![(id.node_id(), b"fits".to_vec())]);
}

#[tokio::test]
async fn a_member_connection_carries_two_large_requests_at_a_time() {
    let (_dir, [a, b]) = members();
    let waiting = || b.handler.waiting.load(std::sync::atomic::Ordering::SeqCst);
    let call = |body: Vec<u8>| {
        let (net, to) = (a.net.clone(), b.id);
        tokio::spawn(async move { net.request(to, 94, body, Duration::from_secs(30)).await })
    };
    // Three large requests that are never answered: two are read and passed
    // on, and the third waits for one of them to finish.
    let large: Vec<_> = (0..3).map(|_| call(vec![0; 100 << 10])).collect();
    for _ in 0..100 {
        if waiting() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(waiting(), 2);
    // Small requests don't wait.
    let small = call(b"small".to_vec());
    let answer = a.net.request(b.id, 1, b"hi".to_vec(), T).await.unwrap();
    assert!(String::from_utf8_lossy(&answer).ends_with(": hi"));
    for _ in 0..100 {
        if waiting() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(waiting(), 3);
    for c in large.into_iter().chain([small]) {
        c.abort();
    }
}

#[tokio::test]
async fn probe_dials_back() {
    let (_dir, [a, b]) = members();
    a.net
        .probe(b.id, a.net.local_addr().unwrap())
        .await
        .unwrap();
    // A dead address fails.
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert!(a.net.probe(b.id, dead).await.is_err());
}

// ------------------------------------------------- non-member connections

fn strict(dir: &Arc<Dir>, idle: Duration, max_guests: usize) -> Node {
    strict_with(dir, idle, max_guests, |_| {})
}

fn strict_with(
    dir: &Arc<Dir>,
    idle: Duration,
    max_guests: usize,
    tweak: impl FnOnce(&mut NetOptions),
) -> Node {
    let mut opts = options();
    opts.guest_read_timeout = Duration::from_secs(1);
    opts.guest_idle = idle;
    opts.max_guests = max_guests;
    tweak(&mut opts);
    node_with(dir, opts)
}

/// A bare QUIC connection from a fresh (non-member) key.
async fn raw_connect(to: &Node, as_id: &Arc<Identity>) -> quinn::Connection {
    raw_connect_via(to, as_id, "127.0.0.1").await
}

/// Like `raw_connect`, from and to the loopback address `ip`.
async fn raw_connect_via(to: &Node, as_id: &Arc<Identity>, ip: &str) -> quinn::Connection {
    let ip: std::net::IpAddr = ip.parse().unwrap();
    // Not `Endpoint::client`: it makes a `::1` socket dual-stack, which fails
    // on Windows (https://github.com/quinn-rs/quinn/issues/2682).
    let ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std::net::UdpSocket::bind((ip, 0)).unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let cfg = cheesecloth_net::tls::client_config(
        as_id,
        to.id,
        Arc::new(quinn::TransportConfig::default()),
    )
    .unwrap();
    let port = to.net.local_addr().unwrap().port();
    ep.connect_with(cfg, (ip, port).into(), "cheesecloth")
        .unwrap()
        .await
        .unwrap()
}

#[tokio::test]
async fn idle_guests_are_closed() {
    let dir = cluster();
    let a = strict(&dir, Duration::from_millis(300), 64);
    dir.members.lock().unwrap().insert(a.id);
    let conn = raw_connect(&a, &Arc::new(Identity::generate())).await;
    assert_closed(&conn, "an idle non-member connection must be closed").await;
}

#[tokio::test]
async fn stalled_guest_requests_time_out() {
    let dir = cluster();
    let a = strict(&dir, Duration::from_secs(30), 64);
    dir.members.lock().unwrap().insert(a.id);
    let conn = raw_connect(&a, &Arc::new(Identity::generate())).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[4, 42, 42]).await.unwrap(); // a partial header, then nothing
    let resp = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(1 << 16))
        .await
        .expect("answered")
        .unwrap();
    let (_, res) = raw::decode_response(&resp).unwrap();
    assert!(res.unwrap_err().contains("not received in time"));
}

#[tokio::test]
async fn slow_joins_are_not_cut_off() {
    let dir = cluster();
    let (a, outsider) = (strict(&dir, Duration::from_millis(300), 64), node(&dir));
    dir.members.lock().unwrap().insert(a.id);
    // The handler takes 1 s, over three times the idle limit.
    let r = outsider
        .net
        .join(CLUSTER, &peer_of(&a), b"slow")
        .await
        .unwrap();
    assert!(r.ends_with(b"slow"));
}

#[tokio::test]
async fn guests_are_capped() {
    let dir = cluster();
    let a = strict(&dir, Duration::from_secs(30), 2);
    dir.members.lock().unwrap().insert(a.id);
    let _g1 = raw_connect(&a, &Arc::new(Identity::generate())).await;
    let _g2 = raw_connect(&a, &Arc::new(Identity::generate())).await;
    let g3 = raw_connect(&a, &Arc::new(Identity::generate())).await;
    assert_closed(&g3, "a third guest must be refused").await;
    // Members aren't guests: they still get in.
    let m = Arc::new(Identity::generate());
    dir.members.lock().unwrap().insert(m.node_id());
    let conn = raw_connect(&a, &m).await;
    assert_kept(&conn, "a member is not a guest").await;
}

#[tokio::test]
async fn guests_are_capped_per_address() {
    let dir = cluster();
    let a = strict_with(&dir, Duration::from_secs(30), 64, |o| {
        o.bind = "[::]:0".parse().unwrap();
        o.max_guests_per_addr = 2;
    });
    dir.members.lock().unwrap().insert(a.id);
    let _g1 = raw_connect_via(&a, &Arc::new(Identity::generate()), "127.0.0.1").await;
    let _g2 = raw_connect_via(&a, &Arc::new(Identity::generate()), "127.0.0.1").await;
    let g3 = raw_connect_via(&a, &Arc::new(Identity::generate()), "127.0.0.1").await;
    assert_closed(&g3, "a third guest from one address must be refused").await;
    // A guest from another address is accepted.
    let other = raw_connect_via(&a, &Arc::new(Identity::generate()), "::1").await;
    assert_kept(&other, "another address has room").await;
    // A guest that leaves frees its place.
    drop(_g1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let g4 = raw_connect_via(&a, &Arc::new(Identity::generate()), "127.0.0.1").await;
    assert_kept(&g4, "room after a guest left").await;
}

#[tokio::test]
async fn busy_guests_are_closed_after_a_while() {
    let dir = cluster();
    let a = strict_with(&dir, Duration::from_secs(1), 64, |o| {
        o.guest_lifetime = Duration::from_millis(1500)
    });
    dir.members.lock().unwrap().insert(a.id);
    let conn = raw_connect(&a, &Arc::new(Identity::generate())).await;
    // Always a request in progress, so never idle.
    let c = conn.clone();
    tokio::spawn(async move {
        while let Ok((mut send, _recv)) = c.open_bi().await {
            let _ = send.write_all(&[4]).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let reason = tokio::time::timeout(Duration::from_secs(8), conn.closed())
        .await
        .expect("closed");
    assert!(format!("{reason}").contains("too long"), "{reason}");
}

#[tokio::test]
async fn a_guest_that_becomes_a_member_is_kept() {
    let dir = cluster();
    let a = strict(&dir, Duration::from_millis(300), 64);
    dir.members.lock().unwrap().insert(a.id);
    let late = Arc::new(Identity::generate());
    let conn = raw_connect(&a, &late).await;
    // Served as a guest for now.
    let e = raw_request(&conn, 1, b"").await.unwrap_err();
    assert!(e.contains("not a member"), "{e}");
    // Its join reaches this node a moment later.
    dir.members.lock().unwrap().insert(late.node_id());
    // Over three times the idle limit.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        conn.close_reason().is_none(),
        "a new member's connection must not be closed"
    );
    // It is a member's connection now, as on the side that dialled.
    assert!(a.net.is_connected(&late.node_id()));
    assert!(
        a.handler
            .connected
            .lock()
            .unwrap()
            .contains(&late.node_id())
    );
}

/// `f`, if it completes within half a second.
fn soon<F: std::future::Future>(f: F) -> tokio::time::Timeout<F> {
    tokio::time::timeout(Duration::from_millis(500), f)
}

#[tokio::test]
async fn guests_get_few_streams_and_members_many() {
    let dir = cluster();
    // Idle long enough that the guest isn't closed while the test runs.
    let a = strict(&dir, Duration::from_secs(5), 64);
    let m = Arc::new(Identity::generate());
    dir.members.lock().unwrap().extend([a.id, m.node_id()]);

    let guest = raw_connect(&a, &Arc::new(Identity::generate())).await;
    let _open = (
        guest.open_bi().await.unwrap(),
        guest.open_bi().await.unwrap(),
    );
    assert!(soon(guest.open_bi()).await.is_err(), "a third stream");
    assert!(soon(guest.open_uni()).await.is_err(), "a one-way stream");
    // They waited for credit, rather than failing.
    assert!(guest.close_reason().is_none());

    let member = raw_connect(&a, &m).await;
    let mut open = Vec::new();
    for _ in 0..20 {
        open.push(soon(member.open_bi()).await.unwrap().unwrap());
    }
    soon(member.open_uni()).await.unwrap().unwrap();

    // A guest that turns out to be a member gets a member's limits.
    let late = Arc::new(Identity::generate());
    let conn = raw_connect(&a, &late).await;
    dir.members.lock().unwrap().insert(late.node_id());
    tokio::time::timeout(Duration::from_secs(5), conn.open_uni())
        .await
        .unwrap()
        .unwrap();
}

// ------------------------------------------------- lost answers and retries

#[tokio::test]
async fn a_lost_answer_is_not_resent_through_a_relay() {
    let (dir, [relay, n1, n2]) = members();
    dir.relays.lock().unwrap().push(relay.id);
    n1.net.connect(relay.id).await.unwrap();
    n2.net.connect(relay.id).await.unwrap();
    n1.net.connect(n2.id).await.unwrap();
    // n2 runs the request, then n1 loses the answer.
    let err = n1.net.request(n2.id, 97, vec![], T).await.unwrap_err();
    assert!(format!("{err:#}").contains("no answer"), "{err:#}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        n2.handler.runs.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the request must run exactly once"
    );
}

#[tokio::test]
async fn an_undeliverable_forward_tries_the_next_relay() {
    let (dir, [r1, r2, n1, n2]) = members();
    // r1 first, but only r2 is connected to n2.
    dir.relays.lock().unwrap().extend([r1.id, r2.id]);
    dir.hidden.lock().unwrap().extend([n1.id, n2.id]);
    n1.net.connect(r1.id).await.unwrap();
    n1.net.connect(r2.id).await.unwrap();
    n2.net.connect(r2.id).await.unwrap();
    let r = n1.net.request(n2.id, 5, b"x".to_vec(), T).await.unwrap();
    assert!(String::from_utf8(r).unwrap().ends_with(": x"));
}

// ------------------------------------------------- errors and edge cases

#[tokio::test]
async fn a_request_to_self_goes_straight_to_the_handler() {
    let (_dir, [a]) = members();
    assert_eq!(a.net.node_id(), a.id);
    let r = a.net.request(a.id, 3, b"me".to_vec(), T).await.unwrap();
    assert!(String::from_utf8(r).unwrap().ends_with("svc 3: me"));
    assert!(a.net.connections().is_empty(), "no connection to itself");
}

#[tokio::test]
async fn nothing_is_sent_outside_a_cluster() {
    let dir = Arc::new(Dir::default());
    let (a, b) = (node(&dir), node(&dir));
    let e = a.net.request(b.id, 1, vec![], T).await.unwrap_err();
    assert!(e.to_string().contains("not in a cluster"), "{e:#}");
    let e = a
        .net
        .forward_via(b.id, b.id, 1, vec![], false)
        .await
        .unwrap_err();
    assert!(matches!(e, cheesecloth_net::CallError::NotSent(_)), "{e:#}");
    assert!(a.net.push_state(b.id, b"x").await.is_err());
    assert!(
        a.net
            .probe(b.id, a.net.local_addr().unwrap())
            .await
            .is_err()
    );
}

/// Waits up to 10 s for `count` to reach `n`, then checks that it stays
/// there for a moment.
async fn settles_at(count: impl Fn() -> usize, n: usize) {
    for _ in 0..500 {
        if count() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(), n);
}

#[tokio::test]
async fn a_relay_makes_four_synchronized_deliveries_at_a_time() {
    let (_dir, relay, n1, n2) = relayed().await;
    let waiting = || n2.handler.waiting.load(std::sync::atomic::Ordering::SeqCst);
    // Six deliveries that n2 never answers.
    let forwards: Vec<_> = (0..6)
        .map(|_| {
            let (net, via, to) = (n1.net.clone(), relay.id, n2.id);
            tokio::spawn(async move { net.forward_via(via, to, 94, vec![], true).await })
        })
        .collect();
    // Four are delivered, and the relay answers them at once. The other two
    // wait for those deliveries to time out.
    settles_at(waiting, 4).await;
    assert_eq!(forwards.iter().filter(|f| f.is_finished()).count(), 4);
    settles_at(waiting, 6).await;
    for f in forwards {
        assert!(f.await.unwrap().unwrap().is_none());
    }
}

#[tokio::test]
async fn a_relay_holds_large_answers_only_with_a_large_slot() {
    let (_dir, relay, n1, n2) = relayed().await;
    let waiting = || n2.handler.waiting.load(std::sync::atomic::Ordering::SeqCst);
    let forward = |service: u8, body: Vec<u8>| {
        let (net, via, to) = (n1.net.clone(), relay.id, n2.id);
        tokio::spawn(async move { net.forward_via(via, to, service, body, false).await })
    };
    // Two large requests that n2 never answers hold both large slots of n1's
    // connection to the relay.
    let large: Vec<_> = (0..2).map(|_| forward(94, vec![0; 100 << 10])).collect();
    settles_at(waiting, 2).await;
    // A small request with a large answer waits for a slot, but one with a
    // small answer doesn't.
    let large_answer = forward(93, vec![]);
    let small = n1
        .net
        .forward_via(relay.id, n2.id, 5, b"small".to_vec(), false)
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&small).ends_with(": small"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!large_answer.is_finished());
    for f in large.into_iter().chain([large_answer]) {
        f.abort();
    }
}

/// A member that never answers can't use up another member's streams or
/// large slots on a relay: when the sender gives up on a request, the relay
/// stops it, and the destination does too.
#[tokio::test]
async fn a_relay_stops_a_forward_when_the_sender_gives_up() {
    let (_dir, _relay, n1, n2) = relayed().await;
    let waiting = || n2.handler.waiting.load(std::sync::atomic::Ordering::SeqCst);
    // More requests than n1 may have streams open to the relay, two of them
    // large, that n2 never answers.
    let stuck: Vec<_> = (0..40)
        .map(|i| {
            let body = if i < 2 { vec![0; 100 << 10] } else { vec![] };
            let (net, to) = (n1.net.clone(), n2.id);
            tokio::spawn(async move { net.request(to, 94, body, Duration::from_secs(3)).await })
        })
        .collect();
    for request in stuck {
        assert!(request.await.unwrap().is_err());
    }
    assert!(waiting() >= 32, "{} delivered", waiting());
    // A small request, and one with a large answer, still get through.
    let r = n1
        .net
        .request(n2.id, 5, b"after".to_vec(), T)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&r).ends_with(": after"));
    let r = n1.net.request(n2.id, 93, vec![], T).await.unwrap();
    assert_eq!(r.len(), 100 << 10);
}

#[tokio::test]
async fn relays_that_cant_deliver_leave_no_route() {
    let (dir, [relay, n1, n2]) = members();
    // The node itself and the destination in the list are skipped.
    dir.relays.lock().unwrap().extend([n1.id, n2.id, relay.id]);
    dir.hidden.lock().unwrap().extend([n1.id, n2.id]);
    n1.net.connect(relay.id).await.unwrap();
    // n2 isn't connected to the relay.
    let e = n1.net.request(n2.id, 5, vec![], T).await.unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains("no route"), "{msg}");
    assert!(msg.contains("not connected to this relay"), "{msg}");

    // A synchronized forward is refused the same way.
    let e = n1
        .net
        .forward_via(relay.id, n2.id, 5, vec![], true)
        .await
        .unwrap_err();
    assert!(matches!(e, cheesecloth_net::CallError::NotSent(_)), "{e:#}");

    // A relay refuses to forward to non-members.
    let stranger = NodeId([7; 32]);
    let e = n1
        .net
        .forward_via(relay.id, stranger, 5, vec![], false)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("not a member"), "{e:#}");

    // A relay that can't be reached is not sent anything.
    let gone = NodeId([8; 32]);
    dir.members.lock().unwrap().insert(gone);
    let e = n1
        .net
        .forward_via(gone, n2.id, 5, vec![], false)
        .await
        .unwrap_err();
    assert!(matches!(e, cheesecloth_net::CallError::NotSent(_)), "{e:#}");
}

/// Sends one request on a raw connection and returns the decoded result.
async fn raw_request(conn: &quinn::Connection, kind: u8, body: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&raw::header(kind, &CLUSTER)).await.unwrap();
    send.write_all(body).await.unwrap();
    send.finish().unwrap();
    let resp = recv.read_to_end(1 << 16).await.unwrap();
    raw::decode_response(&resp).unwrap().1
}

#[tokio::test]
async fn raw_streams_refuse_guests_and_malformed_requests() {
    let dir = cluster();
    let a = node(&dir);
    let m = Arc::new(Identity::generate());
    dir.members.lock().unwrap().extend([a.id, m.node_id()]);
    let guest = raw_connect(&a, &Arc::new(Identity::generate())).await;
    let member = raw_connect(&a, &m).await;
    for kind in [1, 3, 5, 6] {
        // Members-only streams refuse guests.
        let e = raw_request(&guest, kind, b"").await.unwrap_err();
        assert!(e.contains("not a member"), "kind {kind}: {e}");
        assert!(
            raw_request(&member, kind, &[0xff; 3]).await.is_err(),
            "kind {kind}"
        );
    }
    // State is one-way only.
    let e = raw_request(&member, 2, b"").await.unwrap_err();
    assert!(e.contains("unexpected stream kind"), "{e}");
    // So is an unknown stream kind.
    assert!(raw_request(&member, 9, b"").await.is_err());
}

#[tokio::test]
async fn binding_dual_stack_and_to_a_taken_port() {
    let dir = cluster();
    let a = node_with(&dir, NetOptions::new("[::]:0".parse().unwrap()));
    let port = a.net.local_addr().unwrap().port();
    assert!(port != 0);
    let addr = format!("127.0.0.1:{}", {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let p = s.local_addr().unwrap().port();
        std::mem::forget(s);
        p
    });
    let taken = NetOptions::new(addr.parse().unwrap());
    let e = Net::bind(taken, Arc::new(Identity::generate()))
        .err()
        .unwrap();
    assert!(
        format!("{e:#}").contains(&format!("binding {addr}")),
        "{e:#}"
    );

    // A taken dual-stack port is not a missing IPv6: no IPv4 fallback, and
    // the error names the dual-stack address. (Without IPv6 on this host,
    // `a` fell back to IPv4 itself.)
    if a.net.local_addr().unwrap().is_ipv6() {
        let e = Net::bind(
            NetOptions::new(format!("[::]:{port}").parse().unwrap()),
            Arc::new(Identity::generate()),
        )
        .err()
        .unwrap();
        let e = format!("{e:#}");
        assert!(e.contains(&format!("binding [::]:{port}")), "{e}");
    }

    // A node can bind one IPv6 address.
    let b = strict_with(&dir, Duration::from_secs(30), 64, |o| {
        o.bind = "[::1]:0".parse().unwrap()
    });
    dir.members.lock().unwrap().insert(b.id);
    let conn = raw_connect_via(&b, &Arc::new(Identity::generate()), "::1").await;
    assert!(conn.close_reason().is_none());
}

#[tokio::test]
async fn payload_budgets_include_framing_and_oversized_replies_return_errors() {
    let (_dir, [a, b]) = members();
    let error = a
        .net
        .request(b.id, 7, vec![0; cheesecloth_net::MAX_PAYLOAD + 1], T)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("wire budget"));
    let error = a.net.request(b.id, 96, vec![], T).await.unwrap_err();
    assert!(error.to_string().contains("encoded response exceeds"));
    let error = a
        .net
        .push_state(b.id, &vec![0; cheesecloth_net::MAX_STATE_PAYLOAD + 1])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("soft state exceeds"));
    // A bounded request can still use the same connection after either error.
    assert!(a.net.request(b.id, 7, b"ok".to_vec(), T).await.is_ok());
    a.net.close();
    b.net.close();
}
