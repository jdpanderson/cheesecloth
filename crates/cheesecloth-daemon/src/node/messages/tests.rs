use super::*;
use crate::{
    RelayMode,
    proto::{MessageError, Service},
    testing::{harness, within},
};

fn node(i: u8) -> NodeId {
    NodeId([i; 32])
}

fn request(method: &str, params: &str) -> AppMessage {
    AppMessage {
        id: MessageId(rand::random()),
        method: method.into(),
        content: MessageContent::Request(params.into()),
    }
}

/// A JSON string that takes `len` bytes.
fn json_of(len: usize) -> String {
    format!("\"{}\"", "x".repeat(len - 2))
}

/// Gives each sender its full rate again, so a test of another limit
/// doesn't meet the rate.
fn rest(messages: &Messages) {
    messages.state.lock().received.left.clear();
}

#[test]
fn only_well_formed_messages_pass() {
    for good in ["file.offer", "a.b.c", "my-app_2.x"] {
        assert!(request(good, "{}").check().is_ok(), "{good}");
    }
    assert_eq!(request("a.b.c", "1").check().unwrap(), "a");
    let long = format!("a.{}", "b".repeat(MAX_METHOD));
    for bad in [
        "",
        "file",
        ".offer",
        "file.",
        "file..x",
        "File.offer",
        "file.of fer",
        "cheesecloth.x",
        &long,
    ] {
        let e = request(bad, "{}").check().unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidRequest, "{bad}");
    }
    let e = request("a.b", "{oops").check().unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    // Nesting that a JSON reader refuses.
    let e = request("a.b", &"[".repeat(5000)).check().unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    assert!(request("a.b", &json_of(MAX_CONTENT)).check().is_ok());
    let e = request("a.b", &json_of(MAX_CONTENT + 1))
        .check()
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::MessageTooLarge);

    let failed = |code: &str, len| AppMessage {
        content: MessageContent::Reply {
            to: MessageId::default(),
            result: Err(MessageError {
                code: code.into(),
                message: "x".repeat(len),
            }),
        },
        ..request("a.b", "")
    };
    assert!(failed("declined", MAX_CONTENT).check().is_ok());
    assert!(failed("declined", MAX_CONTENT + 1).check().is_err());
    assert!(failed("not a code", 1).check().is_err());

    // The largest valid message fits what a relay passes on.
    let mut largest = failed(&"c".repeat(MAX_METHOD), MAX_CONTENT);
    largest.method = format!("a.{}", "b".repeat(MAX_METHOD - 2));
    largest.check().unwrap();
    let len = postcard::to_stdvec(&largest).unwrap().len();
    assert!(len <= MAX_ENCODED, "{len}");
}

#[tokio::test]
async fn a_message_waits_for_the_app_that_listens() {
    let messages = Arc::<Messages>::default();
    let hello = request("chat.say", "\"hello\"");
    assert_eq!(
        messages.take_in(node(1), hello.clone()),
        MessageAnswer::NoListener
    );
    let chat = messages.listen("chat").unwrap();
    let e = messages.listen("chat").err().unwrap();
    assert_eq!(e.code, ErrorCode::NamespaceInUse);
    assert!(messages.listen("cheesecloth").is_err());
    assert!(messages.listen("a.b").is_err());
    let files = messages.listen("file").unwrap();

    // A try that failed doesn't count as seen. A copy is dropped.
    for _ in 0..2 {
        assert_eq!(
            messages.take_in(node(1), hello.clone()),
            MessageAnswer::Queued
        );
    }
    assert_eq!(
        chat.next(Duration::from_secs(5)).await,
        [(node(1), hello.clone())]
    );
    assert_eq!(
        messages.take_in(node(1), hello.clone()),
        MessageAnswer::Queued
    );
    assert!(chat.next(Duration::ZERO).await.is_empty());
    assert!(files.next(Duration::ZERO).await.is_empty());

    // The namespace is free again once the app is gone.
    drop(chat);
    assert_eq!(
        messages.take_in(node(1), request("chat.say", "1")),
        MessageAnswer::NoListener
    );
    messages.listen("chat").unwrap();
}

#[tokio::test]
async fn a_waiting_app_is_woken() {
    let messages = Arc::<Messages>::default();
    let chat = messages.listen("chat").unwrap();
    let wait = tokio::spawn(async move { chat.next(Duration::from_secs(60)).await });
    tokio::task::yield_now().await;
    messages.take_in(node(1), request("chat.say", "1"));
    assert_eq!(within(wait).await.unwrap().len(), 1);
}

#[tokio::test]
async fn one_member_cannot_fill_the_queue() {
    let messages = Arc::<Messages>::default();
    let chat = messages.listen("chat").unwrap();
    let send = |from| {
        rest(&messages);
        messages.take_in(from, request("chat.say", "1"))
    };
    for _ in 0..QUEUE_PER_SENDER {
        assert_eq!(send(node(1)), MessageAnswer::Queued);
    }
    assert_eq!(send(node(1)), MessageAnswer::QueueFull);
    assert_eq!(send(node(2)), MessageAnswer::Queued);
    // Many together can, and get room again when the app takes some.
    for i in 0..QUEUE - QUEUE_PER_SENDER - 1 {
        assert_eq!(send(node(3 + (i / 16) as u8)), MessageAnswer::Queued);
    }
    assert_eq!(send(node(99)), MessageAnswer::QueueFull);
    assert_eq!(chat.next(Duration::ZERO).await.len(), BATCH);
    assert_eq!(send(node(99)), MessageAnswer::Queued);
    let remembered = messages.state.lock().seen[&node(1)].len();
    assert_eq!(remembered, QUEUE_PER_SENDER);
}

#[test]
fn the_rate_allows_a_burst_and_then_a_steady_flow() {
    let mut rate = Rate::new((10.0, 20.0));
    let start = Instant::now();
    let after = |ms| start + Duration::from_millis(ms);
    let allowed = |rate: &mut Rate, n: u8, at| (0..100).filter(|_| rate.allow(node(n), at)).count();
    assert_eq!(allowed(&mut rate, 1, start), 20);
    // Others are not slowed by it.
    assert_eq!(allowed(&mut rate, 2, start), 20);
    assert_eq!(allowed(&mut rate, 1, after(50)), 0);
    assert_eq!(allowed(&mut rate, 1, after(1050)), 10);
    assert_eq!(allowed(&mut rate, 1, after(60_000)), 20);
}

#[test]
fn a_flood_is_refused_by_the_receiver_and_by_a_relay() {
    let messages = Arc::<Messages>::default();
    let _chat = messages.listen("chat").unwrap();
    let answers: Vec<_> = (0..200)
        .map(|_| messages.take_in(node(1), request("chat.say", "1")))
        .collect();
    assert_eq!(answers.last(), Some(&MessageAnswer::TooFast));
    // Bad messages count too.
    for _ in 0..200 {
        messages.take_in(node(2), request("bad", "1"));
    }
    assert_eq!(
        messages.take_in(node(2), request("chat.say", "1")),
        MessageAnswer::TooFast
    );

    let id = svc::Message::ID;
    let relayed = (0..1000)
        .filter(|_| messages.may_relay(node(1), id, 100).is_ok())
        .count();
    assert!((100..200).contains(&relayed), "{relayed}");
    messages.may_relay(node(2), id, MAX_ENCODED).unwrap();
    assert!(messages.may_relay(node(3), id, MAX_ENCODED + 1).is_err());
    // Other services, such as consensus, have no such limit.
    for _ in 0..1000 {
        messages
            .may_relay(node(1), svc::Paxos::ID, 1 << 20)
            .unwrap();
    }
}

#[test]
fn kept_messages_end_with_their_time_or_their_member() {
    let messages = Messages::default();
    let now = Instant::now();
    let keep = |to, secs| {
        let message = Arc::new(request("a.b", "1"));
        messages.keep(to, message, now + Duration::from_secs(secs))
    };
    for _ in 0..OUTBOX_PER_MEMBER {
        keep(node(1), 10).unwrap();
    }
    assert_eq!(keep(node(1), 10).unwrap_err().code, ErrorCode::QueueFull);
    keep(node(2), 20).unwrap();
    keep(node(3), 20).unwrap();
    let count = || -> usize { messages.due().iter().map(|(_, kept)| kept.len()).sum() };
    messages.prune(now + Duration::from_secs(15), |n| *n != node(3));
    assert_eq!(count(), 1);
    // While one task sends to a member, no other one does.
    assert_eq!(count(), 0);
    messages.sent(node(2), &[]);
    assert_eq!(count(), 1);
}

#[tokio::test]
async fn sending_says_why_it_failed() {
    let h = harness(RelayMode::Never, &[false]).await;
    let n = &h.node;
    let send = |to, ttl| {
        n.send_message(
            to,
            "chat.say".into(),
            MessageContent::Request("1".into()),
            Duration::from_secs(ttl),
        )
    };
    let code = |e: anyhow::Error| e.downcast::<ApiError>().unwrap().code;
    assert_eq!(
        code(send(n.me, 0).await.unwrap_err()),
        ErrorCode::NoListener
    );
    assert_eq!(
        code(send(n.me, 601).await.unwrap_err()),
        ErrorCode::InvalidRequest
    );
    let chat = n.messages.listen("chat").unwrap();
    let (id, state) = send(n.me, 0).await.unwrap();
    assert_eq!(state, SentState::Delivered);
    let got = n.receive_messages(&chat, Duration::ZERO).await.unwrap();
    assert_eq!((got[0].id, got[0].from), (id, n.me));
    assert_eq!(got[0].from_name, "me");
    let one = serde_json::json!(1);
    assert_eq!(got[0].content, ContentView::Request { params: one });
}
