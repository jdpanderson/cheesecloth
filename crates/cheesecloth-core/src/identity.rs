//! Node identity keys and domain-separated signatures.
//!
//! A node's key is a pair: an ML-DSA-65 key and an ECDSA P-384 key. A
//! signature holds a signature of each, and is valid only if both are, so it
//! stays secure while either scheme is. Both parts are made as RFC 10073
//! makes `MLDSA65-ECDSA-P384-SHA512`, with the domain as the context. A node
//! ID is a hash of the public key (see `PublicKey::node_id`).
//!
//! ECDSA signatures are not unique: anyone can make a second valid signature
//! from one. Nothing may depend on signature bytes being unique (see
//! `Signed::content_digest`).

use std::{fmt, io, path::Path};

use aws_lc_rs::{
    digest::{self, SHA512},
    encoding::AsBigEndian,
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65,
        ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, UnparsedPublicKey,
    },
};
use data_encoding::BASE64;
use rand::TryRng;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned, de::Error as _,
};

use crate::{Error, NodeId};

/// The length of an ML-DSA-65 public key.
const MLDSA_PUBLIC_LEN: usize = 1952;
/// The length of a public key: the ML-DSA-65 key, then the P-384 key
/// (uncompressed, 97 bytes).
pub const PUBLIC_KEY_LEN: usize = MLDSA_PUBLIC_LEN + 97;
/// The length of an ML-DSA-65 signature.
const MLDSA_SIGNATURE_LEN: usize = 3309;
/// The longest signature: the ML-DSA-65 signature, then the ECDSA P-384
/// signature (DER, at most 104 bytes).
pub const MAX_SIGNATURE_LEN: usize = MLDSA_SIGNATURE_LEN + 104;
/// The length of the ML-DSA-65 seed that a private key starts with.
const MLDSA_SEED_LEN: usize = 32;

/// RFC 10073's form of a P-384 private key is an RFC 5915 `ECPrivateKey`
/// with the curve's OID and without the public key. These are its DER bytes
/// before and after the 48-byte private value.
const P384_SECRET_HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const P384_SECRET_TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// RFC 10073's prefix, and its label for `MLDSA65-ECDSA-P384-SHA512`.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";

/// What both parts of a signature sign (RFC 10073's M'): the prefix, the
/// label, the context with its length, and a SHA-512 hash of `bytes`. The
/// context is a domain's tag, or a test vector's context in tests.
fn message(ctx: &[u8], bytes: &[u8]) -> Vec<u8> {
    let len = u8::try_from(ctx.len()).expect("a context is at most 255 bytes");
    let hash = digest::digest(&SHA512, bytes);
    [PREFIX, LABEL, &[len], ctx, hash.as_ref()].concat()
}

/// What a signature is for. The domain is part of the signed message, so a
/// signature made for one purpose can never be replayed as another.
#[derive(Clone, Copy, Debug)]
pub enum Domain {
    Promise,
    Verification,
    /// A command submitted for agreement.
    Command,
    /// A member's own member record.
    MemberInfo,
    /// A control-plane message forwarded through a relay.
    Forwarded,
    /// A node's soft state.
    SoftState,
    /// An acceptor's statement that it accepted a value (see *Authenticated
    /// round* in CONSENSUS-SAFETY.md).
    Accept,
    /// The TLS handshake of a control-plane connection.
    Tls,
}

impl Domain {
    fn tag(self) -> &'static [u8] {
        match self {
            Domain::Promise => b"cheesecloth/3 promise",
            Domain::Verification => b"cheesecloth/3 verification",
            Domain::Command => b"cheesecloth/3 command",
            Domain::MemberInfo => b"cheesecloth/3 member-info",
            Domain::Forwarded => b"cheesecloth/3 forwarded",
            Domain::SoftState => b"cheesecloth/3 soft-state",
            Domain::Accept => b"cheesecloth/3 accept",
            Domain::Tls => b"cheesecloth/3 tls",
        }
    }
}

/// Serializes `bytes` as base64 in human-readable formats (JSON) and as
/// bytes otherwise (postcard).
fn ser_bytes<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&BASE64.encode(bytes))
    } else {
        s.serialize_bytes(bytes)
    }
}

fn de_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    if d.is_human_readable() {
        let s = String::deserialize(d)?;
        BASE64
            .decode(s.as_bytes())
            .map_err(|_| D::Error::custom("expected base64"))
    } else {
        serde_bytes_buf(d)
    }
}

/// Bytes as postcard writes them with `serialize_bytes`.
fn serde_bytes_buf<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    struct Bytes;

    impl<'de> serde::de::Visitor<'de> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bytes")
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
    }

    d.deserialize_bytes(Bytes)
}

/// A node's public key: the ML-DSA-65 key, then the P-384 key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8]>);

impl PublicKey {
    /// A key of the right length. Whether it is a valid key is found out
    /// when it checks a signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::Parse(format!(
                "a public key is {PUBLIC_KEY_LEN} bytes, not {}",
                bytes.len()
            )));
        }
        Ok(Self(bytes.into()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The ID of the node that holds this key: a hash of the key.
    pub fn node_id(&self) -> NodeId {
        NodeId(blake3::derive_key("cheesecloth/3 node id", &self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.node_id().short())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ser_bytes(&self.0, s)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        PublicKey::from_bytes(&de_bytes(d)?).map_err(D::Error::custom)
    }
}

/// A signature: the ML-DSA-65 signature, then the ECDSA P-384 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8]>);

impl Signature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A signature of a possible length. Whether it is valid is found out
    /// when it is checked.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if !(MLDSA_SIGNATURE_LEN + 1..=MAX_SIGNATURE_LEN).contains(&bytes.len()) {
            return Err(Error::Parse(format!(
                "a signature of {} bytes",
                bytes.len()
            )));
        }
        Ok(Self(bytes.into()))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({} bytes)", self.0.len())
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ser_bytes(&self.0, s)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Signature::from_bytes(de_bytes(d)?).map_err(D::Error::custom)
    }
}

/// A node's identity key.
pub struct Identity {
    mldsa: PqdsaKeyPair,
    ecdsa: EcdsaKeyPair,
    public: PublicKey,
    id: NodeId,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_secret(&Self::generate_secret()).expect("a new key is valid")
    }

    /// A new private key in RFC 10073's form, which `from_secret` reads:
    /// the ML-DSA-65 seed, then the P-384 key (RFC 5915 DER, without the
    /// public key).
    pub fn generate_secret() -> Vec<u8> {
        let mut seed = [0u8; MLDSA_SEED_LEN];
        rand::rngs::SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        let ecdsa = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
            .expect("operating system randomness unavailable");
        let private = ecdsa
            .private_key()
            .as_be_bytes()
            .expect("a P-384 key encodes");
        [
            &seed[..],
            &P384_SECRET_HEAD,
            private.as_ref(),
            &P384_SECRET_TAIL,
        ]
        .concat()
    }

    pub fn from_secret(secret: &[u8]) -> Result<Self, Error> {
        let bad = |why: &str| Error::Parse(format!("identity key: {why}"));
        let (seed, der) = secret
            .split_at_checked(MLDSA_SEED_LEN)
            .ok_or_else(|| bad("too short"))?;
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| bad("bad ML-DSA-65 seed"))?;
        let ecdsa = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der)
            .map_err(|_| bad("bad P-384 key"))?;
        let public = [mldsa.public_key().as_ref(), ecdsa.public_key().as_ref()].concat();
        let public = PublicKey::from_bytes(&public)?;
        Ok(Self {
            id: public.node_id(),
            mldsa,
            ecdsa,
            public,
        })
    }

    /// Loads the key stored at `path`, or creates one there (mode 0600).
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        let secret = crate::fs::load_or_create_key(path, Self::generate_secret)?;
        Self::from_secret(&secret).map_err(|e| {
            let why = if secret.len() == 32 {
                "it holds an Ed25519 key from an older release. Networks can't be upgraded \
                 in place: remove the node's state directory, then make or join a network again"
                    .to_string()
            } else {
                e.to_string()
            };
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {why}", path.display()),
            )
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.id
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, domain: Domain, bytes: &[u8]) -> Signature {
        self.sign_with_context(domain.tag(), bytes)
    }

    fn sign_with_context(&self, ctx: &[u8], bytes: &[u8]) -> Signature {
        let message = message(ctx, bytes);
        let mut sig = vec![0; MLDSA_SIGNATURE_LEN];
        let len = self
            .mldsa
            .sign_with_context(&message, LABEL, &mut sig)
            .expect("ML-DSA-65 signs");
        debug_assert_eq!(len, MLDSA_SIGNATURE_LEN);
        let ecdsa = self
            .ecdsa
            .sign(&SystemRandom::new(), &message)
            .expect("ECDSA P-384 signs");
        sig.extend_from_slice(ecdsa.as_ref());
        Signature(sig.into())
    }

    /// Signs `value`, producing a self-describing envelope.
    pub fn seal<T: Serialize>(&self, domain: Domain, value: &T) -> Signed<T> {
        let body = postcard::to_stdvec(value).expect("serializable");
        Signed {
            signer: self.node_id(),
            sig: self.sign(domain, &body),
            body,
            _marker: std::marker::PhantomData,
        }
    }
}

/// Checks that `signer` signed `bytes`: `key` must be its key (see
/// `PublicKey::node_id`), and both parts of `sig` must be valid with it.
/// So a key may come from anywhere, even a state not checked yet: a key
/// that isn't the signer's never passes.
pub fn verify(
    signer: &NodeId,
    key: &PublicKey,
    domain: Domain,
    bytes: &[u8],
    sig: &Signature,
) -> Result<(), Error> {
    if key.node_id() != *signer {
        return Err(Error::BadSignature);
    }
    verify_with_context(key, domain.tag(), bytes, sig)
}

/// Checks that both parts of `sig` are valid signatures of `bytes` with
/// `key`, in the context `ctx`.
fn verify_with_context(
    key: &PublicKey,
    ctx: &[u8],
    bytes: &[u8],
    sig: &Signature,
) -> Result<(), Error> {
    let message = message(ctx, bytes);
    let (mldsa_key, ecdsa_key) = key.0.split_at(MLDSA_PUBLIC_LEN);
    let (mldsa_sig, ecdsa_sig) = sig
        .0
        .split_at_checked(MLDSA_SIGNATURE_LEN)
        .ok_or(Error::BadSignature)?;
    let mldsa = ParsedPublicKey::new(&ML_DSA_65, mldsa_key).map_err(|_| Error::BadSignature)?;
    PqdsaVerifier::new(&mldsa)
        .map_err(|_| Error::BadSignature)?
        .verify_with_context(&message, LABEL, mldsa_sig)
        .map_err(|_| Error::BadSignature)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_key)
        .verify(&message, ecdsa_sig)
        .map_err(|_| Error::BadSignature)
}

/// A value serialized with postcard and signed by `signer`.
///
/// The bytes, not the value, are signed, so the signature stays checkable
/// whatever serde does with the type.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Signed<T> {
    pub signer: NodeId,
    pub body: Vec<u8>,
    pub sig: Signature,
    #[serde(skip)]
    _marker: std::marker::PhantomData<fn() -> T>,
}

impl<T> Signed<T> {
    /// An envelope from its parts, such as a body and a signature stored
    /// apart. Nothing is checked until it is opened.
    pub fn from_parts(signer: NodeId, body: Vec<u8>, sig: Signature) -> Self {
        Self {
            signer,
            body,
            sig,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T> Clone for Signed<T> {
    fn clone(&self) -> Self {
        Self {
            signer: self.signer,
            body: self.body.clone(),
            sig: self.sig.clone(),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T> std::fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signed")
            .field("signer", &self.signer)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl<T> PartialEq for Signed<T> {
    fn eq(&self, other: &Self) -> bool {
        self.signer == other.signer && self.body == other.body && self.sig == other.sig
    }
}

impl<T> Eq for Signed<T> {}

impl<T: DeserializeOwned> Signed<T> {
    /// Checks the signature with `key`, the signer's key, and decodes the
    /// value.
    pub fn open(&self, domain: Domain, key: &PublicKey) -> Result<T, Error> {
        verify(&self.signer, key, domain, &self.body, &self.sig)?;
        self.decode()
    }

    /// Decodes the value without checking the signature: only to find the
    /// key that then checks it, such as a key in the value itself.
    pub fn decode(&self) -> Result<T, Error> {
        postcard::from_bytes(&self.body).map_err(|e| Error::Parse(e.to_string()))
    }

    /// A hash of the whole envelope, with the signature. The cluster ID is
    /// made from it. One body can have more than one valid signature, so to
    /// tell whether a value was seen before, use [`Self::content_digest`].
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&self.signer.0);
        h.update(&self.body);
        h.update(self.sig.as_bytes());
        *h.finalize().as_bytes()
    }

    /// A hash of the signer and the body, without the signature, used to
    /// detect replays. It is the same for every valid signature of the body:
    /// a signer can always make a second signature, and with some schemes,
    /// such as ECDSA, anyone can.
    pub fn content_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("cheesecloth/1 signed content");
        h.update(&self.signer.0);
        h.update(&self.body);
        *h.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests;
