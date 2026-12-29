//! TLS 1.3 with RFC 7250 raw public keys: each node's own composite key
//! (ML-DSA-65 and ECDSA P-384, see `cheesecloth_core::identity`).
//!
//! - The dialler pins the node ID of the node it's calling. A node ID is a
//!   hash of the key, so this pins the key.
//! - The acceptor accepts any client that proves it holds a key; the
//!   application then decides what that key's node may do.
//!
//! TLS has no code point for this scheme, so both sides use one from the
//! private-use range (`SCHEME`). Only cheesecloth nodes speak this protocol
//! (see `ALPN`), so it can't clash with anything.

use std::sync::Arc;

use anyhow::{Context, Result};
use cheesecloth_core::{
    ALPN, Domain, Identity, NodeId, PUBLIC_KEY_LEN, PublicKey, Signature, verify,
};
use quinn::{
    ClientConfig, Connection, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    DigitallySignedStruct, DistinguishedName, SignatureAlgorithm, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{
        AlwaysResolvesServerRawPublicKeys,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, Signer, SigningKey},
};

/// DER prefix of a SubjectPublicKeyInfo for `id-MLDSA65-ECDSA-P384-SHA512`
/// (1.3.6.1.5.5.7.6.46, RFC 10073), with no parameters. The key follows,
/// `PUBLIC_KEY_LEN` (2049) bytes.
const SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x08, 0x12, // SEQUENCE, 2066 bytes
    0x30, 0x0a, // SEQUENCE, 10 bytes
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2e, // the OID
    0x03, 0x82, 0x08, 0x02, 0x00, // BIT STRING, 2050 bytes, no unused bits
];

/// The TLS signature scheme of a node's key, from the private-use range.
const SCHEME: SignatureScheme = SignatureScheme::Unknown(0xfe46);

/// The server name used when dialling. Ignored by the verifier: peers are
/// identified by key only.
pub const SERVER_NAME: &str = "cheesecloth";
/// The server name used for reachability dial-backs, so the acceptor can tell
/// them apart from real connections.
pub const PROBE_SERVER_NAME: &str = "probe.cheesecloth";

/// aws-lc-rs, with one key exchange: hybrid P-384 and ML-KEM-1024
/// (SecP384r1MLKEM1024). It is secure while either part is, so traffic
/// recorded now stays private if one of them is broken later. It uses P-384
/// rather than a 256-bit curve, as node identities do. Every node offers only
/// this group, so the server never has to ask for another key share.
fn provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::SECP384R1MLKEM1024],
        ..default_provider()
    })
}

fn spki(key: &PublicKey) -> Vec<u8> {
    [&SPKI_PREFIX[..], key.as_bytes()].concat()
}

fn presented_key(der: &[u8]) -> Result<PublicKey, rustls::Error> {
    let bad = |why: &str| rustls::Error::General(format!("peer identity: {why}"));
    let key = der
        .strip_prefix(&SPKI_PREFIX)
        .ok_or(bad("not a cheesecloth key"))?;
    if key.len() != PUBLIC_KEY_LEN {
        return Err(bad("bad key length"));
    }
    PublicKey::from_bytes(key).map_err(|e| bad(&e.to_string()))
}

/// Checks the peer's handshake signature with the key it presented.
fn verify_tls13(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    check_handshake(message, cert, dss.scheme, dss.signature())
}

fn check_handshake(
    message: &[u8],
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    sig: &[u8],
) -> Result<HandshakeSignatureValid, rustls::Error> {
    if scheme != SCHEME {
        return Err(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ));
    }
    let key = presented_key(cert)?;
    let bad = || rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature);
    let sig = Signature::from_bytes(sig.to_vec()).map_err(|_| bad())?;
    verify(&key.node_id(), &key, Domain::Tls, message, &sig).map_err(|_| bad())?;
    Ok(HandshakeSignatureValid::assertion())
}

fn no_tls12() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
}

/// Signs this node's side of a handshake with its identity key.
#[derive(Clone)]
struct NodeKey(Arc<Identity>);

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeKey({})", self.0.node_id().short())
    }
}

impl SigningKey for NodeKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0x46)
    }
}

impl Signer for NodeKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(Domain::Tls, message).as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

fn certified_key(id: &Arc<Identity>) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki(id.public_key()))],
        Arc::new(NodeKey(id.clone())),
    ))
}

#[derive(Debug)]
struct PinnedServer {
    expected: NodeId,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if presented_key(end_entity)?.node_id() != self.expected {
            return Err(rustls::Error::General(
                "server presented an unexpected key".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct AnyNodeClient;

impl ClientCertVerifier for AnyNodeClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        presented_key(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The TLS side of [`server_config`], with the crypto of `provider`.
fn tls_server_config(
    me: &Arc<Identity>,
    provider: Arc<CryptoProvider>,
) -> Result<rustls::ServerConfig> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyNodeClient))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified_key(me),
        )));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok(tls)
}

/// The TLS side of [`client_config`], with the crypto of `provider`.
fn tls_client_config(
    me: &Arc<Identity>,
    expected: NodeId,
    provider: Arc<CryptoProvider>,
) -> Result<rustls::ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer { expected }))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified_key(me),
        )));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok(tls)
}

pub fn server_config(me: &Arc<Identity>, transport: Arc<TransportConfig>) -> Result<ServerConfig> {
    let tls = tls_server_config(me, provider())?;
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport);
    Ok(config)
}

pub fn client_config(
    me: &Arc<Identity>,
    expected: NodeId,
    transport: Arc<TransportConfig>,
) -> Result<ClientConfig> {
    let tls = tls_client_config(me, expected, provider())?;
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport);
    Ok(config)
}

/// The node ID of the remote side of a connection: the hash of the key it
/// proved it holds.
pub fn peer_id(conn: &Connection) -> Result<NodeId> {
    Ok(peer_key(conn)?.node_id())
}

/// The key the remote side of a connection proved it holds.
pub fn peer_key(conn: &Connection) -> Result<PublicKey> {
    let identity = conn.peer_identity().context("no peer identity")?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("unexpected identity type"))?;
    Ok(presented_key(certs.first().context("empty identity")?)?)
}

/// The server name the client asked for, on an accepted connection.
pub fn requested_server_name(conn: &Connection) -> Option<String> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
}

#[cfg(test)]
mod tests;
