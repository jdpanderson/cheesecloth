use data_encoding::HEXLOWER;

use super::*;

#[test]
fn signatures_are_domain_separated() {
    let id = Identity::generate();
    let key = id.public_key();
    let sealed = id.seal(Domain::Command, &42u32);
    assert_eq!(sealed.open(Domain::Command, key).unwrap(), 42);
    assert!(sealed.open(Domain::Forwarded, key).is_err());

    let mut forged = sealed.clone();
    forged.body = postcard::to_stdvec(&43u32).unwrap();
    assert!(forged.open(Domain::Command, key).is_err());
}

#[test]
fn envelopes_compare_and_hash_by_content() {
    let id = Identity::generate();
    let a = id.seal(Domain::Command, &1u8);
    let b = a.clone();
    assert_eq!(a, b);
    assert_eq!(a.digest(), b.digest());
    let c = id.seal(Domain::Command, &2u8);
    assert_ne!(a, c);
    assert_ne!(a.digest(), c.digest());
    assert!(format!("{a:?}").contains("body_len: 1"));
    // A body that isn't the promised type fails to decode.
    let wrong = id.seal(Domain::Command, &());
    let wrong: Signed<u64> = Signed {
        signer: wrong.signer,
        body: wrong.body,
        sig: wrong.sig,
        _marker: std::marker::PhantomData,
    };
    assert!(matches!(
        wrong.open(Domain::Command, id.public_key()),
        Err(Error::Parse(_))
    ));
}

#[test]
fn a_signature_checks_only_with_the_signers_key() {
    let (id, other) = (Identity::generate(), Identity::generate());
    let sealed = id.seal(Domain::Command, &1u8);
    let check = |signer: &NodeId, key: &PublicKey| {
        verify(signer, key, Domain::Command, &sealed.body, &sealed.sig)
    };
    assert!(check(&id.node_id(), id.public_key()).is_ok());
    // Another node's key, given as the signer's or as its own.
    assert!(sealed.open(Domain::Command, other.public_key()).is_err());
    assert!(check(&id.node_id(), other.public_key()).is_err());
    assert!(check(&other.node_id(), other.public_key()).is_err());
    // The signer's key, given for another node.
    assert!(check(&other.node_id(), id.public_key()).is_err());
    let mut claimed = sealed.clone();
    claimed.signer = other.node_id();
    assert!(claimed.open(Domain::Command, id.public_key()).is_err());
    // Bytes that aren't a key.
    let bogus = PublicKey::from_bytes(&[0xff; PUBLIC_KEY_LEN]).unwrap();
    assert!(check(&bogus.node_id(), &bogus).is_err());
    assert!(PublicKey::from_bytes(&[0; 32]).is_err());
}

/// A signature is valid only if both of its parts are, so it holds while
/// either scheme does.
#[test]
fn both_parts_of_a_signature_must_be_valid() {
    let id = Identity::generate();
    let key = id.public_key();
    let a = id.sign(Domain::Command, b"a");
    let b = id.sign(Domain::Command, b"b");
    let me = id.node_id();
    assert!(verify(&me, key, Domain::Command, b"a", &a).is_ok());
    let (a_mldsa, a_ecdsa) = a.as_bytes().split_at(MLDSA_SIGNATURE_LEN);
    let (b_mldsa, b_ecdsa) = b.as_bytes().split_at(MLDSA_SIGNATURE_LEN);
    // Each part, taken from a signature of other bytes.
    for mixed in [[a_mldsa, b_ecdsa].concat(), [b_mldsa, a_ecdsa].concat()] {
        let mixed = Signature::from_bytes(mixed).unwrap();
        assert!(verify(&me, key, Domain::Command, b"a", &mixed).is_err());
    }
    // Lengths that can't be a signature don't decode.
    assert!(Signature::from_bytes(a_mldsa.to_vec()).is_err());
    assert!(Signature::from_bytes(vec![0; MAX_SIGNATURE_LEN + 1]).is_err());
}

#[test]
fn keys_are_created_once_and_reloaded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub/identity.key");
    let a = Identity::load_or_create(&path).unwrap();
    let b = Identity::load_or_create(&path).unwrap();
    assert_eq!(a.node_id(), b.node_id());

    std::fs::write(&path, b"short").unwrap();
    let err = Identity::load_or_create(&path).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    // A key from a release before this scheme says so.
    std::fs::write(&path, [7; 32]).unwrap();
    let err = Identity::load_or_create(&path).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("older release"), "{err}");
    // A directory in the way is some other I/O error, passed through.
    assert!(Identity::load_or_create(dir.path()).is_err());
}

/// A private key made once by `Identity::generate_secret`.
const SECRET: &str = "83beffc2343e9310af0050a1a560ac2591328b7dc2c08f45d57d0ecde6af051e\
     303e0201010430d5a485fde268906f8983282819e47f8242501a21bd357c4cea\
     0d32fd317849a29ad970a37a4c511a5b0976c7f52a9adea00706052b81040022";

fn golden_identity() -> Identity {
    Identity::from_secret(&HEXLOWER.decode(SECRET.as_bytes()).unwrap()).unwrap()
}

/// Keys, signatures and envelopes are stored on disk and sent between nodes,
/// so their bytes must never change, even with a new crypto library.
#[test]
fn keys_and_envelopes_keep_their_bytes() {
    let id = golden_identity();
    assert_eq!(
        HEXLOWER.encode(&id.node_id().0),
        "49eaf228819a624209dffb9d0f52bf474d8f1bdbf06429cefe7ef3b6e330442d"
    );
    // An envelope `id` sealed once. Signing is randomized, so a new one has
    // another signature, but this one must stay valid.
    let hex: String = include_str!("envelope.hex").split_whitespace().collect();
    let golden = HEXLOWER.decode(hex.as_bytes()).unwrap();
    let decoded: Signed<u32> = postcard::from_bytes(&golden).unwrap();
    assert_eq!(decoded.open(Domain::Command, id.public_key()).unwrap(), 42);
    assert_eq!(postcard::to_stdvec(&decoded).unwrap(), golden);
    // A new envelope has the same bytes up to the signature: the signer and
    // the body, each with its length.
    let sealed = postcard::to_stdvec(&id.seal(Domain::Command, &42u32)).unwrap();
    assert_eq!(sealed[..34], golden[..34]);
    // A signature that is cut short doesn't decode.
    assert!(postcard::from_bytes::<Signed<u32>>(&golden[..golden.len() - 1]).is_err());
}

/// RFC 10073's test case for `MLDSA65-ECDSA-P384-SHA512` (Appendix E). See
/// `rfc10073.json.license` for where it comes from.
#[derive(Deserialize)]
struct Vectors {
    m: String,
    ctx: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: String,
    pk: String,
    sk: String,
    s: String,
    s_with_context: String,
}

/// Our keys and signatures are the standard's: we read its private key,
/// make its public key, and accept its signatures.
#[test]
fn rfc_10073_test_vectors_pass() {
    let vectors: Vectors = serde_json::from_str(include_str!("rfc10073.json")).unwrap();
    let base64 = |s: &str| BASE64.decode(s.as_bytes()).unwrap();
    let [case] = &vectors.tests[..] else {
        panic!("one test case")
    };
    assert_eq!(case.tc_id, "id-MLDSA65-ECDSA-P384-SHA512");
    let (m, ctx) = (base64(&vectors.m), base64(&vectors.ctx));
    let sk = base64(&case.sk);
    let key = PublicKey::from_bytes(&base64(&case.pk)).unwrap();
    let s = Signature::from_bytes(base64(&case.s)).unwrap();
    let s_ctx = Signature::from_bytes(base64(&case.s_with_context)).unwrap();

    // The private key gives the public key.
    let id = Identity::from_secret(&sk).unwrap();
    assert_eq!(id.public_key(), &key);
    // Both signatures are valid, each only in its own context.
    assert!(verify_with_context(&key, b"", &m, &s).is_ok());
    assert!(verify_with_context(&key, &ctx, &m, &s_ctx).is_ok());
    assert!(verify_with_context(&key, &ctx, &m, &s).is_err());
    assert!(verify_with_context(&key, b"", &m, &s_ctx).is_err());
    // A new signature with the private key is valid with the public key.
    let ours = id.sign_with_context(&ctx, &m);
    assert!(verify_with_context(&key, &ctx, &m, &ours).is_ok());
    // A new private key has the standard's form: only the ML-DSA seed and
    // the P-384 private value differ.
    let new = Identity::generate_secret();
    let value = MLDSA_SEED_LEN + P384_SECRET_HEAD.len();
    assert_eq!(new.len(), sk.len());
    assert_eq!(new[MLDSA_SEED_LEN..value], sk[MLDSA_SEED_LEN..value]);
    assert_eq!(new[value + 48..], sk[value + 48..]);
}

impl<T> Signed<T> {
    /// The same signer and body with a second valid signature, made by `id`.
    /// Signing is randomized, so signing again makes another signature.
    pub(crate) fn signed_again(&self, id: &Identity, domain: Domain) -> Signed<T> {
        assert_eq!(id.node_id(), self.signer, "only the signer signs again");
        Signed::from_parts(self.signer, self.body.clone(), id.sign(domain, &self.body))
    }
}

#[test]
fn content_digests_leave_out_the_signature() {
    let id = Identity::generate();
    let a = id.seal(Domain::Command, &1u8);
    let again = a.signed_again(&id, Domain::Command);
    assert_ne!(a.sig, again.sig);
    assert_eq!(again.open(Domain::Command, id.public_key()).unwrap(), 1);
    assert_ne!(a.digest(), again.digest());
    assert_eq!(a.content_digest(), again.content_digest());

    // The signer and the body both count.
    let other_body = id.seal(Domain::Command, &2u8);
    assert_ne!(a.content_digest(), other_body.content_digest());
    let other_signer = Identity::generate().seal(Domain::Command, &1u8);
    assert_ne!(a.content_digest(), other_signer.content_digest());
}

/// Content digests key the recent commands in the agreed state, so every
/// node of a release must compute the same bytes.
#[test]
fn content_digests_keep_their_bytes() {
    let sealed = golden_identity().seal(Domain::Command, &42u32);
    assert_eq!(
        HEXLOWER.encode(&sealed.content_digest()),
        "a305e7ad3d44f594fd0d2a2a9323f2227e3ea119d3623e7281cba99ff7498b76"
    );
}
