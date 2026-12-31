//! Requests: direct calls, routing through relays, the relay and destination
//! sides of forwarding, replay protection, soft-state pushes and joins.

use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use cheesecloth_core::{ClusterId, Domain, NodeId, Signed, now_ms, token::TokenPeer};
use quinn::{Connection, VarInt};
use tracing::debug;

use crate::{
    CallError, Handler, Net,
    conn::{SMALL_REQUEST, Share, read_body},
    tls,
    wire::{
        DirectRequest, Envelope, ForwardOutcome, ForwardRequest, Kind, MAX_MESSAGE, check_payload,
        decode_response, header, seq_from_ms, seq_ms,
    },
};

/// Forwarded messages older than this (by their sequence number's clock) are refused.
/// Forwarded messages are relayed by other members, so they get their own
/// window: it need not match the state machine's `REPLAY_WINDOW` for
/// commands, although both are ten minutes.
const FORWARD_WINDOW_MS: u64 = 10 * 60 * 1000;
/// A join waits for a change to be agreed on the member's side, so it gets
/// longer.
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a relay tries a synchronized delivery. Its answer is dropped,
/// and a late delivery is of no use.
const SYNCHRONIZED_TIMEOUT: Duration = Duration::from_secs(5);

/// How `call_reading` reads an answer.
enum Answer<'a> {
    /// Up to the message limit, at once: the answer to this node's own
    /// request.
    Whole,
    /// Up to the message limit, but more than `SMALL_REQUEST` only with a
    /// large slot for `Share`'s request: an answer this node relays.
    Relayed(&'a mut Share),
    /// Up to `SMALL_REQUEST`: an answer this node drops.
    Dropped,
}

impl Net {
    /// Sends one request on a new stream and waits for the answer.
    ///
    /// The peer acts on a request only once it has all of it (the stream's
    /// end), so anything that fails before `finish` is `NotSent`, and anything
    /// after is `Lost`.
    pub(crate) async fn call(
        &self,
        conn: &Connection,
        kind: Kind,
        cluster: ClusterId,
        body: &[u8],
    ) -> Result<Vec<u8>, CallError> {
        self.call_reading(conn, kind, cluster, body, Answer::Whole)
            .await
    }

    /// `call`, reading the answer as `answer` says.
    async fn call_reading(
        &self,
        conn: &Connection,
        kind: Kind,
        cluster: ClusterId,
        body: &[u8],
        answer: Answer<'_>,
    ) -> Result<Vec<u8>, CallError> {
        if body.len() > kind.max_message() {
            return Err(CallError::NotSent(anyhow!(
                "encoded request exceeds the wire limit"
            )));
        }
        let not_sent = |e: &dyn std::fmt::Display| CallError::NotSent(anyhow!("{e}"));
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| not_sent(&e))?;
        let t0 = now_ms();
        send.write_all(&header(kind, cluster))
            .await
            .map_err(|e| not_sent(&e))?;
        send.write_all(body).await.map_err(|e| not_sent(&e))?;
        send.finish().map_err(|e| not_sent(&e))?;
        let lost = |e: &dyn std::fmt::Display| CallError::Lost(anyhow!("{e:#}"));
        let buf = match answer {
            Answer::Whole => recv.read_to_end(MAX_MESSAGE).await.map_err(|e| lost(&e))?,
            Answer::Relayed(share) => read_body(&mut recv, MAX_MESSAGE, SMALL_REQUEST, share)
                .await
                .map_err(|e| lost(&e))?,
            Answer::Dropped => recv
                .read_to_end(SMALL_REQUEST)
                .await
                .map_err(|e| lost(&e))?,
        };
        let t1 = now_ms();
        let (theirs, res) = decode_response(&buf).map_err(|e| lost(&e))?;
        if let Ok(peer) = tls::peer_id(conn)
            && self.dir().is_member(&peer)
        {
            self.record_clock(peer, theirs as i64 - ((t0 + t1) / 2) as i64);
        }
        res.map_err(CallError::Remote)
    }

    pub(crate) fn next_seq(&self) -> u64 {
        let base = seq_from_ms(now_ms());
        let mut cur = self.0.seq.load(Ordering::Relaxed);
        loop {
            let next = base.max(cur + 1);
            match self
                .0
                .seq
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Sends a request to a member: directly when possible, otherwise through
    /// a relay. The error is `CallError::Lost` if the member may have acted
    /// on the request without this node learning it, as after a timeout.
    pub async fn request(
        &self,
        to: NodeId,
        service: u8,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, self.request_inner(to, service, body))
            .await
            .map_err(|_| CallError::Lost(anyhow!("request to {} timed out", to.short())))?
    }

    pub(crate) async fn request_inner(
        &self,
        to: NodeId,
        service: u8,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        check_payload(&body)?;
        let cluster = self.cluster_id().context("not in a cluster")?;
        if to == self.0.me {
            return self
                .0
                .handler
                .request(to, service, body)
                .await
                .map_err(|e| anyhow!(e));
        }
        // Directly if possible. Only a request that certainly didn't reach
        // the peer is tried again through a relay: a lost answer might mean
        // it already ran.
        let direct = match self.connect(to).await {
            Ok(conn) => {
                let req = postcard::to_stdvec(&DirectRequest {
                    service,
                    body: body.clone(),
                })?;
                match self.call(&conn, Kind::Direct, cluster, &req).await {
                    Ok(r) => return Ok(r),
                    Err(CallError::NotSent(e)) => e,
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => e,
        };
        let forwarders = self.dir().forwarders(&to);
        let mut errors = vec![format!("direct: {direct:#}")];
        for via in forwarders {
            if via == self.0.me || via == to {
                continue;
            }
            match self
                .forward_via(via, to, service, body.clone(), false)
                .await
            {
                Ok(Some(r)) => return Ok(r),
                Ok(None) => bail!("relay returned no response"),
                Err(CallError::NotSent(e)) => errors.push(format!("via {}: {e:#}", via.short())),
                Err(e) => return Err(e.into()),
            }
        }
        bail!("no route to {}: {}", to.short(), errors.join("; "))
    }

    /// Sends a message to `to` through the relay `via`.
    ///
    /// With `synchronized`, the relay doesn't wait for the destination's
    /// response. It times its delivery and its (empty) response to us so both
    /// arrive at the same moment, using its RTT measurements to each side.
    pub async fn forward_via(
        &self,
        via: NodeId,
        to: NodeId,
        service: u8,
        body: Vec<u8>,
        synchronized: bool,
    ) -> Result<Option<Vec<u8>>, CallError> {
        let not_sent = |e: anyhow::Error| CallError::NotSent(e);
        let cluster = self
            .cluster_id()
            .context("not in a cluster")
            .map_err(not_sent)?;
        let sent = Instant::now();
        let seq = self.next_seq();
        let envelope = self.0.identity.seal(
            Domain::Forwarded,
            &Envelope {
                cluster,
                from: self.0.me,
                to,
                seq,
                reply_to: None,
                service,
                body,
            },
        );
        let conn = self.connect(via).await.map_err(not_sent)?;
        let req = postcard::to_stdvec(&ForwardRequest {
            envelope,
            synchronized,
        })
        .map_err(|e| not_sent(e.into()))?;
        let outcome = match self.call(&conn, Kind::Forward, cluster, &req).await {
            Ok(bytes) => postcard::from_bytes::<ForwardOutcome>(&bytes)
                .map_err(|e| CallError::Lost(e.into()))?,
            // The relay itself refused the message: nothing was delivered.
            Err(CallError::Remote(e)) => return Err(not_sent(anyhow!("relay refused: {e}"))),
            Err(e) => return Err(e),
        };
        let signed = match outcome {
            ForwardOutcome::Answered(Some(signed)) => signed,
            ForwardOutcome::Answered(None) if synchronized => return Ok(None),
            ForwardOutcome::Answered(None) => {
                return Err(CallError::Lost(anyhow!("relay returned no response")));
            }
            ForwardOutcome::Refused(e) => return Err(CallError::Remote(e)),
            ForwardOutcome::NotDelivered(e) => return Err(not_sent(anyhow!("{e}"))),
            ForwardOutcome::Lost(e) => return Err(CallError::Lost(anyhow!("{e}"))),
        };
        // The destination answered; if the answer doesn't check out, treat it
        // as lost (the request may have run).
        let bad = |why: &str| CallError::Lost(anyhow!("{why}"));
        let key = self
            .dir()
            .member_key(&to)
            .ok_or_else(|| bad("the destination is no longer a member"))?;
        let env = signed
            .open(Domain::Forwarded, &key)
            .map_err(|_| bad("badly signed response"))?;
        if !(signed.signer == to && env.from == to && env.to == self.0.me) {
            return Err(bad("response from the wrong node"));
        }
        if !(env.cluster == cluster && env.reply_to == Some(seq)) {
            return Err(bad("mismatched response"));
        }
        self.record_answer(to, sent);
        Ok(Some(env.body))
    }

    /// Relay side of a forward. Errors before anything is sent to the
    /// destination are returned as errors (the origin may try another relay);
    /// what happened after that is reported in the `ForwardOutcome`.
    ///
    /// The relay holds the request's large body or answer only with a large
    /// slot of the sender's connection (see `Share`). It makes a few
    /// synchronized deliveries at once for each connection, and gives each
    /// `SYNCHRONIZED_TIMEOUT`.
    pub(crate) async fn relay(
        &self,
        from_conn: &Connection,
        peer: NodeId,
        req: ForwardRequest,
        share: &mut Share,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.dir().is_relay(&self.0.me),
            "relaying is disabled on this node"
        );
        // The peer proved it holds this key when the connection was made.
        let env = req
            .envelope
            .open(Domain::Forwarded, &tls::peer_key(from_conn)?)?;
        ensure!(
            req.envelope.signer == peer && env.from == peer,
            "can only forward own messages"
        );
        ensure!(env.to != peer, "can't forward a message to its sender");
        ensure!(self.dir().is_member(&env.to), "destination is not a member");
        self.0
            .handler
            .may_relay(peer, env.service, env.body.len())
            .map_err(|e| anyhow!(e))?;
        let to_conn = self
            .live(&env.to)
            .context("destination not connected to this relay")?;
        let cluster = self.cluster_id().context("not in a cluster")?;
        let body = postcard::to_stdvec(&req.envelope)?;
        if req.synchronized {
            // The delivery outlives this request, so it takes the request's
            // large slot, if any, with the body.
            let held = (share.synchronized().await?, share.slot.take());
            // One-way delay estimates: half of each connection's RTT.
            let d_from = from_conn.rtt() / 2;
            let d_to = to_conn.rtt() / 2;
            let net = self.clone();
            let deliver_after = d_from.saturating_sub(d_to);
            tokio::spawn(async move {
                let deliver = async {
                    tokio::time::sleep(deliver_after).await;
                    net.call_reading(&to_conn, Kind::Deliver, cluster, &body, Answer::Dropped)
                        .await
                };
                match tokio::time::timeout(SYNCHRONIZED_TIMEOUT, deliver).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => debug!("synchronized delivery failed: {e:#}"),
                    Err(_) => debug!("synchronized delivery timed out"),
                }
                drop(held);
            });
            tokio::time::sleep(d_to.saturating_sub(d_from)).await;
            return Ok(postcard::to_stdvec(&ForwardOutcome::Answered(None))?);
        }
        let answer = Answer::Relayed(share);
        let outcome = match self
            .call_reading(&to_conn, Kind::Deliver, cluster, &body, answer)
            .await
        {
            Ok(resp) => match postcard::from_bytes::<Signed<Envelope>>(&resp) {
                Ok(signed) => ForwardOutcome::Answered(Some(signed)),
                Err(e) => ForwardOutcome::Lost(format!("unreadable answer: {e}")),
            },
            Err(CallError::Remote(e)) => ForwardOutcome::Refused(e),
            Err(CallError::NotSent(e)) => ForwardOutcome::NotDelivered(format!("{e:#}")),
            Err(CallError::Lost(e)) => ForwardOutcome::Lost(format!("{e:#}")),
        };
        Ok(postcard::to_stdvec(&outcome)?)
    }

    /// Destination side of a forward.
    pub(crate) async fn deliver(
        &self,
        handler: Arc<dyn Handler>,
        signed: Signed<Envelope>,
    ) -> Result<Vec<u8>> {
        let key = self
            .dir()
            .member_key(&signed.signer)
            .context("sender is not a member")?;
        let env = signed.open(Domain::Forwarded, &key)?;
        let cluster = self.cluster_id().context("not in a cluster")?;
        ensure!(env.cluster == cluster, "wrong cluster");
        ensure!(env.to == self.0.me, "not addressed to this node");
        ensure!(signed.signer == env.from, "sender mismatch");
        self.check_fresh(env.from, env.seq)?;
        // The envelope's sequence number carries the sender's clock.
        self.record_clock(env.from, seq_ms(env.seq) as i64 - now_ms() as i64);
        let body = handler
            .request(env.from, env.service, env.body)
            .await
            .map_err(|e| anyhow!(e))?;
        let reply = self.0.identity.seal(
            Domain::Forwarded,
            &Envelope {
                cluster,
                from: self.0.me,
                to: env.from,
                seq: self.next_seq(),
                reply_to: Some(env.seq),
                service: env.service,
                body,
            },
        );
        Ok(postcard::to_stdvec(&reply)?)
    }

    /// Refuses a forwarded message that is too old or was already seen.
    pub(crate) fn check_fresh(&self, from: NodeId, seq: u64) -> Result<()> {
        let now = now_ms();
        let sent = seq_ms(seq);
        ensure!(
            sent.abs_diff(now) <= FORWARD_WINDOW_MS,
            "message outside the replay window"
        );
        let mut seen = self.0.seen.lock();
        let set = seen.entry(from).or_default();
        let oldest = seq_from_ms(now.saturating_sub(FORWARD_WINDOW_MS));
        while set.first().is_some_and(|s| *s < oldest) {
            set.pop_first();
        }
        ensure!(set.insert(seq), "replayed message");
        Ok(())
    }

    /// Pushes soft state to a connected member. Never dials.
    pub async fn push_state(&self, to: NodeId, body: &[u8]) -> Result<()> {
        ensure!(
            body.len() <= Kind::State.max_message(),
            "soft state exceeds {} bytes",
            Kind::State.max_message()
        );
        let cluster = self.cluster_id().context("not in a cluster")?;
        let conn = self.live(&to).context("not connected")?;
        let mut send = conn.open_uni().await?;
        send.write_all(&header(Kind::State, cluster)).await?;
        send.write_all(body).await?;
        send.finish()?;
        Ok(())
    }

    /// Redeems an invite (or asks about a pending join): dials one of the
    /// listed members, pinning its key. A timeout counts as `Lost`: the
    /// request may have been delivered.
    pub async fn join(
        &self,
        cluster: ClusterId,
        peer: &TokenPeer,
        body: &[u8],
    ) -> Result<Vec<u8>, CallError> {
        tokio::time::timeout(JOIN_TIMEOUT, self.join_inner(cluster, peer, body))
            .await
            .map_err(|_| {
                CallError::Lost(anyhow!(
                    "no answer from {} within {JOIN_TIMEOUT:?}",
                    peer.node_id.short()
                ))
            })?
    }

    pub(crate) async fn join_inner(
        &self,
        cluster: ClusterId,
        peer: &TokenPeer,
        body: &[u8],
    ) -> Result<Vec<u8>, CallError> {
        if let Some(conn) = self.live(&peer.node_id) {
            return self.call(&conn, Kind::Join, cluster, body).await;
        }
        // A connection just for this exchange. Neither side uses it for
        // anything else, so close it once the answer is in.
        let conn = self
            .dial_any(peer.node_id, &peer.addrs, tls::SERVER_NAME)
            .await
            .map_err(CallError::NotSent)?;
        let res = self.call(&conn, Kind::Join, cluster, body).await;
        conn.close(VarInt::from_u32(0), b"done");
        res
    }
}
