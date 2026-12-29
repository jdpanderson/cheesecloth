use super::*;
use rustls::{ClientConnection, Connection, HandshakeKind, NamedGroup, ServerConnection};

#[test]
fn only_our_raw_keys_are_accepted() {
    let id = Identity::generate();
    let spki = spki(id.public_key());
    assert_eq!(presented_key(&spki).unwrap(), *id.public_key());
    assert!(
        presented_key(&spki[..spki.len() - 1]).is_err(),
        "wrong length"
    );
    let mut other = spki.clone();
    other[8] ^= 1;
    assert!(presented_key(&other).is_err(), "another algorithm");

    let cert = CertificateDer::from(spki);
    let name = ServerName::try_from("cheesecloth").unwrap();
    let now = UnixTime::now();
    let pinned =
        |expected| PinnedServer { expected }.verify_server_cert(&cert, &[], &name, &[], now);
    assert!(pinned(NodeId([1; 32])).is_err());
    assert!(pinned(id.node_id()).is_ok());
    assert!(AnyNodeClient.verify_client_cert(&cert, &[], now).is_ok());
}

/// The lengths in the DER prefix match the key that follows it.
#[test]
fn the_spki_prefix_fits_the_key() {
    let spki = spki(Identity::generate().public_key());
    let len = |at: usize| usize::from(u16::from_be_bytes([SPKI_PREFIX[at], SPKI_PREFIX[at + 1]]));
    assert_eq!(len(2), spki.len() - 4, "the outer sequence");
    assert_eq!(len(18), PUBLIC_KEY_LEN + 1, "the bit string");
}

/// A handshake signature counts only with the scheme and key of the node
/// that made it.
#[test]
fn handshake_signatures_are_checked_with_the_presented_key() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let cert = CertificateDer::from(spki(a.public_key()));
    let message = b"transcript";
    let sig = |id: &Identity, domain| id.sign(domain, message).as_bytes().to_vec();
    let check =
        |message: &[u8], scheme, sig: Vec<u8>| check_handshake(message, &cert, scheme, &sig);
    assert!(check(message, SCHEME, sig(&a, Domain::Tls)).is_ok());
    assert!(check(b"other", SCHEME, sig(&a, Domain::Tls)).is_err());
    assert!(check(message, SCHEME, sig(&b, Domain::Tls)).is_err());
    assert!(check(message, SignatureScheme::ED25519, sig(&a, Domain::Tls)).is_err());
    // A signature made for another purpose.
    assert!(check(message, SCHEME, sig(&a, Domain::Command)).is_err());
}

/// Every key exchange group that aws-lc-rs has, except SecP384r1MLKEM1024.
fn other_groups() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{ALL_KX_GROUPS, default_provider};
    Arc::new(CryptoProvider {
        kx_groups: ALL_KX_GROUPS
            .iter()
            .copied()
            .filter(|g| g.name() != NamedGroup::secp384r1MLKEM1024)
            .collect(),
        ..default_provider()
    })
}

/// Runs a TLS handshake in memory. Gives the group both sides agreed on, and
/// whether the server had to ask the client for another key share.
fn handshake(
    client: rustls::ClientConfig,
    server: rustls::ServerConfig,
) -> (NamedGroup, HandshakeKind) {
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let mut client = Connection::from(ClientConnection::new(Arc::new(client), name).unwrap());
    let mut server = Connection::from(ServerConnection::new(Arc::new(server)).unwrap());
    for _ in 0..10 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        send(&mut client, &mut server);
        send(&mut server, &mut client);
    }
    assert!(!client.is_handshaking(), "client still handshaking");
    assert!(!server.is_handshaking(), "server still handshaking");
    let group = client.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(
        server.negotiated_key_exchange_group().unwrap().name(),
        group
    );
    (group, client.handshake_kind().unwrap())
}

fn send(from: &mut Connection, to: &mut Connection) {
    try_send(from, to).unwrap();
}

/// Passes what `from` has to send to `to`. Gives the error `to` found in it.
fn try_send(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

/// Nodes agree on SecP384r1MLKEM1024, with no second round for another key
/// share.
#[test]
fn nodes_agree_on_p384_and_ml_kem_1024() {
    let (a, b) = (
        Arc::new(Identity::generate()),
        Arc::new(Identity::generate()),
    );
    let client = tls_client_config(&a, b.node_id(), provider()).unwrap();
    let server = tls_server_config(&b, provider()).unwrap();
    assert_eq!(
        handshake(client, server),
        (NamedGroup::secp384r1MLKEM1024, HandshakeKind::Full)
    );
}

/// A node neither offers nor accepts any other key exchange.
#[test]
fn nodes_refuse_any_other_key_exchange() {
    let (a, b) = (
        Arc::new(Identity::generate()),
        Arc::new(Identity::generate()),
    );
    for (what, client, server) in [
        (
            "a node calls a peer with other groups",
            provider(),
            other_groups(),
        ),
        (
            "a peer with other groups calls a node",
            other_groups(),
            provider(),
        ),
    ] {
        let client = tls_client_config(&a, b.node_id(), client).unwrap();
        let server = tls_server_config(&b, server).unwrap();
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let mut client = Connection::from(ClientConnection::new(Arc::new(client), name).unwrap());
        let mut server = Connection::from(ServerConnection::new(Arc::new(server)).unwrap());
        assert_eq!(
            try_send(&mut client, &mut server),
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            )),
            "{what}"
        );
    }
}

#[test]
fn a_client_refuses_a_server_with_another_key() {
    let (a, b, c) = (
        Arc::new(Identity::generate()),
        Arc::new(Identity::generate()),
        Arc::new(Identity::generate()),
    );
    let client = tls_client_config(&a, c.node_id(), provider()).unwrap();
    let server = tls_server_config(&b, provider()).unwrap();
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let mut client = Connection::from(ClientConnection::new(Arc::new(client), name).unwrap());
    let mut server = Connection::from(ServerConnection::new(Arc::new(server)).unwrap());
    try_send(&mut client, &mut server).unwrap();
    let e = try_send(&mut server, &mut client).unwrap_err();
    assert!(e.to_string().contains("unexpected key"), "{e}");
}
