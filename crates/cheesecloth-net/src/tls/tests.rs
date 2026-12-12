use super::*;
use rustls::{ClientConnection, Connection, HandshakeKind, NamedGroup, ServerConnection};

#[test]
fn only_our_raw_ed25519_keys_are_accepted() {
    let id = Identity::generate();
    let spki = [&ED25519_SPKI_PREFIX[..], id.node_id().as_bytes()].concat();
    assert_eq!(presented_key(&spki).unwrap(), id.node_id());
    assert!(presented_key(&spki[1..]).is_err(), "wrong length");
    let mut other = spki.clone();
    other[0] ^= 1;
    assert!(presented_key(&other).is_err(), "not an ed25519 SPKI");

    let server = PinnedServer {
        expected: NodeId([1; 32]),
        provider: provider(),
    };
    let cert = CertificateDer::from(spki);
    let name = ServerName::try_from("cheesecloth").unwrap();
    let now = UnixTime::now();
    assert!(
        server
            .verify_server_cert(&cert, &[], &name, &[], now)
            .is_err()
    );
    let client = AnyEd25519Client {
        provider: provider(),
    };
    assert!(client.verify_client_cert(&cert, &[], now).is_ok());
}

/// The key exchange groups of older releases, which used ring: no ML-KEM.
fn older_release() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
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
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
    }
    to.process_new_packets().unwrap();
}

#[test]
fn nodes_agree_on_hybrid_post_quantum_key_exchange() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let client = tls_client_config(&a, b.node_id(), provider()).unwrap();
    let server = tls_server_config(&b, provider()).unwrap();
    assert_eq!(
        handshake(client, server),
        (NamedGroup::X25519MLKEM768, HandshakeKind::Full)
    );
}

#[test]
fn nodes_of_older_releases_connect_with_x25519() {
    let (a, b) = (Identity::generate(), Identity::generate());
    // A new node calls an older one. The client also sent an X25519 share,
    // so there is no extra round trip.
    let client = tls_client_config(&a, b.node_id(), provider()).unwrap();
    let server = tls_server_config(&b, older_release()).unwrap();
    assert_eq!(
        handshake(client, server),
        (NamedGroup::X25519, HandshakeKind::Full)
    );
    // An older node calls a new one.
    let client = tls_client_config(&a, b.node_id(), older_release()).unwrap();
    let server = tls_server_config(&b, provider()).unwrap();
    assert_eq!(
        handshake(client, server),
        (NamedGroup::X25519, HandshakeKind::Full)
    );
}
