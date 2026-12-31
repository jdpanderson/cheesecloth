use std::time::Duration;

use cheesecloth_core::state::Permissions;

use super::*;
use crate::testing::{api_client, serve, within};

#[tokio::test]
async fn shutdown_closes_idle_api_clients_and_releases_the_daemon() {
    let (d, _dir) = crate::testing::daemon("api-stop", crate::RelayMode::Never).await;
    let weak = Arc::downgrade(&d);
    let socket = d.opts.socket_path().unwrap();
    let server = tokio::spawn(d.clone().serve_api());
    let client = api_client(&socket).await;
    let (read, mut write) = tokio::io::split(client);
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"\"status\"\n").await.unwrap();
    assert!(lines.next_line().await.unwrap().is_some());
    d.shutdown().await;
    assert!(lines.next_line().await.unwrap().is_none());
    server.await.unwrap().unwrap();
    drop(d);
    assert!(weak.upgrade().is_none());
}

/// Waits until `n` stop requests are queued.
async fn queued(d: &Daemon, n: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while d.stop_requests.lock().len() < n {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("queued stop requests");
}

#[tokio::test]
async fn every_stop_request_is_answered() {
    let (d, _dir) = crate::testing::daemon("api-stop-twice", crate::RelayMode::Never).await;
    let (server, socket) = serve(&d).await;
    // Holding the operation lock keeps shutdown from finishing. Shutdown
    // starts with the first stop; the second client connects after that.
    let op = d.op.lock().await;
    let mut clients = Vec::new();
    for n in 1..=2 {
        let (read, mut write) = tokio::io::split(ipc::connect(&socket).await.unwrap());
        write.write_all(b"{\"cmd\":\"stop\"}\n").await.unwrap();
        queued(&d, n).await;
        clients.push((BufReader::new(read).lines(), write));
    }
    drop(op);
    for (lines, _) in &mut clients {
        assert_eq!(
            within(lines.next_line()).await.unwrap().unwrap(),
            "{\"ok\":null}"
        );
    }
    within(server).await.unwrap().unwrap();
}

/// A stop answers after the requests before it on its connection, then
/// ends the connection and `serve`. Once the API work has stopped (as in
/// shutdown, before the listener stops), other requests get an error.
#[tokio::test]
async fn stop_follows_other_requests_on_one_connection_and_ends_serve() {
    for stopping in [false, true] {
        let name = format!("api-stop-after-{stopping}");
        let (d, _dir) = crate::testing::daemon(&name, crate::RelayMode::Never).await;
        let (server, socket) = serve(&d).await;
        if stopping {
            d.api_work.stop().await;
        }
        let client = ipc::connect(&socket).await.unwrap();
        let (read, mut write) = tokio::io::split(client);
        let mut lines = BufReader::new(read).lines();
        write
            .write_all(b"{\"cmd\":\"status\"}\n{\"cmd\":\"stop\"}\n")
            .await
            .unwrap();
        let status = within(lines.next_line()).await.unwrap().unwrap();
        if stopping {
            assert_eq!(code_of(&status), "shutting_down", "{status}");
        } else {
            assert!(status.starts_with("{\"ok\":{"), "{status}");
        }
        assert_eq!(
            within(lines.next_line()).await.unwrap().unwrap(),
            "{\"ok\":null}"
        );
        assert!(within(lines.next_line()).await.unwrap().is_none());
        within(server).await.unwrap().unwrap();
        assert!(matches!(&*d.phase.read(), Phase::Stopped));
    }
}

#[tokio::test]
async fn a_stop_client_that_goes_away_does_not_hold_up_shutdown() {
    let (d, _dir) = crate::testing::daemon("api-stop-gone", crate::RelayMode::Never).await;
    let (server, socket) = serve(&d).await;
    let op = d.op.lock().await;
    let mut client = ipc::connect(&socket).await.unwrap();
    client.write_all(b"{\"cmd\":\"stop\"}\n").await.unwrap();
    queued(&d, 1).await;
    drop(client);
    drop(op);
    within(server).await.unwrap().unwrap();
    assert!(matches!(&*d.phase.read(), Phase::Stopped));
}

#[tokio::test]
async fn a_signal_shuts_down_without_stop_requests() {
    let (d, _dir) = crate::testing::daemon("api-signal", crate::RelayMode::Never).await;
    within(crate::serve(d.clone(), async {})).await.unwrap();
    assert!(matches!(&*d.phase.read(), Phase::Stopped));
}

/// The `code` of an error answer line.
fn code_of(line: &str) -> String {
    let answer: serde_json::Value = serde_json::from_str(line).expect(line);
    answer["err"]["code"].as_str().expect(line).to_string()
}

/// The error code of `req`'s answer, or None for success.
async fn answer_code(d: &Arc<Daemon>, req: ApiRequest) -> Option<ErrorCode> {
    match d.handle_api(req).await {
        ApiResponse::Ok(_) => None,
        ApiResponse::Err(e) => Some(e.code),
    }
}

/// Checks that each request in `cases` is refused with its code.
async fn assert_codes(d: &Arc<Daemon>, cases: impl IntoIterator<Item = (ApiRequest, ErrorCode)>) {
    for (req, code) in cases {
        assert_eq!(answer_code(d, req.clone()).await, Some(code), "{req:?}");
    }
}

#[tokio::test]
async fn refused_requests_get_the_code_of_the_refusal() {
    let (d, _dir) = crate::testing::daemon("api-codes", crate::RelayMode::Never).await;
    let not_in_cluster = [
        ApiRequest::Peers,
        ApiRequest::Invite {
            permissions: Permissions::ALL,
        },
        ApiRequest::Pending,
        ApiRequest::ConfigGet,
    ];
    let token = ApiRequest::Join {
        token: "not a token".into(),
    };
    assert_codes(
        &d,
        not_in_cluster
            .map(|req| (req, ErrorCode::NotInCluster))
            .into_iter()
            .chain([
                (token, ErrorCode::InvalidToken),
                // A stop needs a connection to answer on.
                (ApiRequest::Stop, ErrorCode::InvalidRequest),
            ]),
    )
    .await;
    assert!(d.stop_requests.lock().is_empty());

    let init = ApiRequest::Init {
        strict_security: false,
        ipv4_range: None,
    };
    assert_eq!(answer_code(&d, init.clone()).await, None);
    let config_set = |key: &str, value: &str| ApiRequest::ConfigSet {
        key: key.into(),
        value: value.into(),
    };
    assert_codes(
        &d,
        [
            (init, ErrorCode::AlreadyInCluster),
            (
                ApiRequest::Remove { node: "zz".into() },
                ErrorCode::NoSuchMember,
            ),
            (
                ApiRequest::Remove {
                    node: d.node_id().to_string(),
                },
                ErrorCode::RemoveSelf,
            ),
            (config_set("acceptors", "many"), ErrorCode::InvalidSetting),
            (config_set("colour", "blue"), ErrorCode::InvalidSetting),
            (
                config_set("approvals_required", "-1"),
                ErrorCode::InvalidSetting,
            ),
            // The ranges are shown by `config get`, but can't be set.
            (
                config_set("ipv4_range", "10.0.0.0/8"),
                ErrorCode::InvalidSetting,
            ),
            (
                config_set("ipv6_prefix", "fd00::/64"),
                ErrorCode::InvalidSetting,
            ),
            // From the cluster's own refusal (`CommandError`).
            (
                ApiRequest::Approve {
                    proposal: cheesecloth_core::ProposalId::default(),
                },
                ErrorCode::NoSuchProposal,
            ),
        ],
    )
    .await;
    // This node's own row has a path state for programs.
    let ApiResponse::Ok(peers) = d.handle_api(ApiRequest::Peers).await else {
        panic!("peers failed");
    };
    assert_eq!(peers[0]["path_state"], "self");
    d.shutdown().await;
}

/// Serves one in-memory connection with `access`, and returns the
/// client's lines and its write half.
fn connect_with(
    d: &Arc<Daemon>,
    access: Access,
) -> (
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(d.clone().serve_connection(server, access));
    let (read, write) = tokio::io::split(client);
    (BufReader::new(read).lines(), write)
}

#[tokio::test]
async fn a_connection_is_served_as_its_access_allows() {
    let (d, _dir) = crate::testing::daemon("api-access", crate::RelayMode::Never).await;
    // A bad line is an invalid request.
    let (mut lines, mut write) = connect_with(&d, Access::Full);
    write
        .write_all(b"not json\n{\"cmd\":\"fly\"}\n")
        .await
        .unwrap();
    for _ in 0..2 {
        let line = within(lines.next_line()).await.unwrap().unwrap();
        assert_eq!(code_of(&line), "invalid_request", "{line}");
    }

    // An operator may do all but stop.
    let (mut lines, mut write) = connect_with(&d, Access::Operator);
    write
        .write_all(b"{\"cmd\":\"status\"}\n{\"cmd\":\"stop\"}\n{\"cmd\":\"hello\"}\n")
        .await
        .unwrap();
    let status = within(lines.next_line()).await.unwrap().unwrap();
    assert!(status.starts_with("{\"ok\":{"), "{status}");
    let stop = within(lines.next_line()).await.unwrap().unwrap();
    assert_eq!(code_of(&stop), "permission_denied", "{stop}");
    assert!(d.stop_requests.lock().is_empty());
    // The connection still serves requests after the refused stop.
    let hello = within(lines.next_line()).await.unwrap().unwrap();
    assert!(hello.contains("\"api\":"), "{hello}");

    // A refused client gets the reason and nothing more: the request is
    // not read.
    let refusal = ApiError::new(ErrorCode::PermissionDenied, "not you");
    let (mut lines, mut write) = connect_with(&d, Access::Refused(refusal));
    let _ = write.write_all(b"{\"cmd\":\"status\"}\n").await;
    assert_eq!(
        within(lines.next_line()).await.unwrap().unwrap(),
        r#"{"err":{"code":"permission_denied","message":"not you"}}"#
    );
    assert!(within(lines.next_line()).await.unwrap().is_none());
    d.shutdown().await;
}

/// A line sent on an API connection, and its answer as JSON.
async fn exchange(
    lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    write: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
    request: &str,
) -> serde_json::Value {
    write
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let line = within(lines.next_line()).await.unwrap().unwrap();
    serde_json::from_str(&line).unwrap()
}

/// Waits until `n` namespaces have a listener.
async fn listening(d: &Arc<Daemon>, n: usize) {
    let node = d.node().unwrap();
    within(async {
        while node.messages.listeners() != n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_connection_listens_for_messages_until_it_closes() {
    let (d, _dir) = crate::testing::daemon("api-messages", crate::RelayMode::Never).await;
    d.init(None).await.unwrap();
    const WAIT: &str = r#"{"cmd":"message_receive","namespace":"chat","wait_secs":60}"#;
    const POLL: &str = r#"{"cmd":"message_receive","namespace":"chat","wait_secs":0}"#;
    let say = |params: &str| {
        let to = d.node_id();
        format!(r#"{{"cmd":"message_send","to":"{to}","method":"chat.say","params":{params}}}"#)
    };
    let (mut app, mut app_write) = connect_with(&d, Access::Operator);
    let (mut other, mut other_write) = connect_with(&d, Access::Operator);

    let answer = exchange(&mut other, &mut other_write, &say("1")).await;
    assert_eq!(answer["err"]["code"], "no_listener");

    // The app waits, and gets the message as it was sent.
    app_write
        .write_all(format!("{WAIT}\n").as_bytes())
        .await
        .unwrap();
    listening(&d, 1).await;
    let answer = exchange(&mut other, &mut other_write, POLL).await;
    assert_eq!(answer["err"]["code"], "namespace_in_use");
    let sent = exchange(&mut other, &mut other_write, &say(r#"{"n":[1,"é"]}"#)).await;
    assert_eq!(sent["ok"]["state"], "delivered");
    let line = within(app.next_line()).await.unwrap().unwrap();
    let got: serde_json::Value = serde_json::from_str(&line).unwrap();
    let message = &got["ok"]["messages"][0];
    assert_eq!(message["id"], sent["ok"]["id"]);
    assert_eq!(message["params"], serde_json::json!({"n": [1, "é"]}));

    // Between two requests, the connection still listens.
    let sent = exchange(&mut other, &mut other_write, &say("2")).await;
    assert_eq!(sent["ok"]["state"], "delivered");
    let got = exchange(&mut app, &mut app_write, POLL).await;
    assert_eq!(got["ok"]["messages"][0]["params"], 2);
    let got = exchange(&mut app, &mut app_write, POLL).await;
    assert_eq!(got, serde_json::json!({"ok": {"messages": []}}));

    // A request sent during the wait is answered after it.
    let first = r#"{"cmd":"message_receive","namespace":"chat","wait_secs":1}"#;
    app_write
        .write_all(format!("{first}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
        .await
        .unwrap();
    let line = within(app.next_line()).await.unwrap().unwrap();
    assert_eq!(line, r#"{"ok":{"messages":[]}}"#);
    let line = within(app.next_line()).await.unwrap().unwrap();
    assert!(line.contains("\"api\":"), "{line}");

    // An app that goes away while it waits frees the namespace.
    app_write
        .write_all(format!("{WAIT}\n").as_bytes())
        .await
        .unwrap();
    drop((app, app_write));
    listening(&d, 0).await;

    // Shutdown ends a wait, with an answer.
    other_write
        .write_all(format!("{WAIT}\n").as_bytes())
        .await
        .unwrap();
    listening(&d, 1).await;
    within(d.shutdown()).await;
    let line = within(other.next_line()).await.unwrap().unwrap();
    assert_eq!(code_of(&line), "shutting_down");
}

#[tokio::test]
async fn message_requests_are_checked() {
    let (d, _dir) = crate::testing::daemon("api-message-codes", crate::RelayMode::Never).await;
    let send = |method: &str, params| ApiRequest::MessageSend {
        to: d.node_id().to_string(),
        method: method.into(),
        params,
        ttl_secs: 0,
    };
    let one = serde_json::json!(1);
    assert_codes(&d, [(send("a.b", one.clone()), ErrorCode::NotInCluster)]).await;
    d.init(None).await.unwrap();
    let both = ApiRequest::MessageReply {
        to: d.node_id().to_string(),
        method: "a.b".into(),
        reply_to: Default::default(),
        result: Some(one.clone()),
        error: Some(crate::proto::MessageError {
            code: "no".into(),
            message: "no".into(),
        }),
        ttl_secs: 0,
    };
    let receive = ApiRequest::MessageReceive {
        namespace: "a".into(),
        wait_secs: 0,
    };
    assert_codes(
        &d,
        [
            (send("nodot", one), ErrorCode::InvalidRequest),
            (
                send("a.b", "x".repeat(20_000).into()),
                ErrorCode::MessageTooLarge,
            ),
            (both, ErrorCode::InvalidRequest),
            // It needs a connection to listen on.
            (receive, ErrorCode::InvalidRequest),
        ],
    )
    .await;
    let (mut lines, mut write) = connect_with(&d, Access::Operator);
    for bad in [
        r#"{"cmd":"message_receive","namespace":"a","wait_secs":3601}"#,
        r#"{"cmd":"message_receive","namespace":"cheesecloth","wait_secs":0}"#,
    ] {
        let answer = exchange(&mut lines, &mut write, bad).await;
        assert_eq!(answer["err"]["code"], "invalid_request", "{bad}");
    }
    d.shutdown().await;
}
