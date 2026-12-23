//! The public entry points that verify a server's certificate and keys, on
//! arbitrary DER and on edits of one real chain (docsrs.com under Amazon
//! Root CA 1, with its embedded SCTs and the three logs that signed them).
//!
//! Input layout: octet 0 modulo 6 selects what the rest is.
//!
//! - 0: a SubjectPublicKeyInfo, then a signature scheme in the first two
//!   octets for `check_certificate_verify_scheme`;
//! - 1: a log key for `CtLog::new`;
//! - 2: edits of the chain (see `Edit`), for `WebPkiVerifier::verify_now`;
//! - 3: edits of the leaf and of the issuer key, for the CT policy alone;
//! - 4: a clock (4 octets), a policy for a stale log list (1), and a host
//!   name, for the unchanged chain;
//! - 5: certificates, each with a two-octet length, as the whole chain.
//!
//! Properties:
//!
//! - a key is read exactly when the reference reads it as the DER of RFC
//!   5280 §4.1 with one of the algorithms of RFC 3279 §2.3, RFC 5480 §2.1.1
//!   and RFC 8410 §3, and only the schemes of RFC 9846 §4.3.3 fit it;
//! - the unchanged chain verifies, and no change of an octet of the leaf or
//!   the intermediate does (RFC 5280 §6.1.3 (a)); a changed root verifies only
//!   with the name and the key of the anchor unchanged (§6.1.1 (d));
//! - the CT policy accepts an edited certificate only with the precertificate
//!   the logs signed, and the issuer's key, unchanged (RFC 6962 §3.2), and
//!   only when the algorithm of the TBSCertificate and a signature are what
//!   follows it (RFC 5280 §4.1);
//! - the chain verifies for the names of the leaf alone, within its validity,
//!   and, unless the policy skips the check, within the age of the log list.
#![no_main]

#[path = "certificate_verification/der.rs"]
mod der;

use bytes::Bytes;
use core::time::Duration;
use kasen_handshake::{
    client::ServerTarget,
    clock::ManualClock,
    message::certificate::CertificateEntry,
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, Transparency, WebPkiVerifier,
        public_key::{PublicKeyAlgorithm, SubjectPublicKey},
        transparency::{CtLog, EmbeddedSctPolicy, LogList, LogState, StaleLogListAction},
    },
};
use libfuzzer_sys::fuzz_target;
use nitori_crypto::SignatureScheme;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::RefCellSynchronization;
use time::UtcDateTime;

macro_rules! data {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../../crates/kasen_handshake/testdata/docsrs/",
            $file
        ))
    };
}

const LEAF: &[u8] = data!("docsrs-com.der");
const INTERMEDIATE: &[u8] = data!("amazon-rsa-2048-m04.der");
const ROOT: &[u8] = data!("amazon-root-ca-1.der");
const LOG_KEYS: [(&[u8], &str); 3] = [
    (data!("google-xenon2027h1.spki.der"), "Google"),
    (data!("cloudflare-nimbus2027.spki.der"), "Cloudflare"),
    (
        data!("letsencrypt-sycamore2027h1.spki.der"),
        "Let's Encrypt",
    ),
];

/// 2026-11-03T13:38:43Z, when the log list was published.
const PUBLISHED: u64 = 1_793_713_123;
/// 2026-11-04T00:00:00Z.
const NOW: u64 = 1_793_750_400;
/// The validity of the leaf.
const NOT_BEFORE: u64 = 1_790_640_000;
const NOT_AFTER: u64 = 1_807_747_199;
/// The age at which the policy stops trusting its list.
const MAX_AGE: u64 = 70 * 86_400;
const NAMES: [&str; 3] = ["docsrs.com", "www.docs.rs", "www.docsrs.com"];

type Policy = EmbeddedSctPolicy<RefCellSynchronization>;

fn at(seconds: u64) -> UtcDateTime {
    UtcDateTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn policy(when_stale: StaleLogListAction) -> Policy {
    let logs = LOG_KEYS
        .map(|(key, operator)| {
            CtLog::new(&AwsLcBackend, key, operator, LogState::Usable).expect("a log key")
        })
        .to_vec();
    Policy::with_list_age(
        LogList::new(logs, at(PUBLISHED)),
        Duration::from_secs(MAX_AGE),
        when_stale,
    )
}

/// Verifies `chain` for `name` at `now` against `root`, distrusting
/// `distrusted`. `None` when `root` is not an anchor.
fn verify(
    root: &[u8],
    chain: &[&[u8]],
    name: &ServerTarget,
    now: u64,
    when_stale: StaleLogListAction,
    distrusted: Option<&[u8]>,
) -> Option<Result<SubjectPublicKey, ()>> {
    let entries: Vec<_> = chain
        .iter()
        .map(|der| CertificateEntry::new(Bytes::copy_from_slice(der), Vec::new()))
        .collect::<Result<_, _>>()
        .ok()?;
    let verifier = WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::<RefCellSynchronization>::from_certificates([root]).ok()?,
        SpkiDistrustList::<RefCellSynchronization>::new(distrusted),
        NoRevocationCheck,
        policy(when_stale),
        ManualClock::<RefCellSynchronization>::new(at(now)),
    );
    Some(verifier.verify_now(name, &entries).map_err(drop))
}

/// An edit of a byte string: 4 octets, a kind, a two-octet offset and a
/// value.
fn edit(bytes: &mut Vec<u8>, edit: &[u8; 4]) {
    let [kind, a, b, value] = *edit;
    if bytes.is_empty() {
        return;
    }
    let at = usize::from(u16::from_be_bytes([a, b])) % bytes.len();
    match kind % 5 {
        0 => bytes[at] ^= value,
        1 => bytes[at] = value,
        2 => bytes.insert(at, value),
        3 => {
            bytes.remove(at);
        }
        _ if value == 0 => bytes.truncate(at),
        _ => bytes.push(value),
    }
}

fn keys(spki: &[u8], scheme: u16) {
    let read = SubjectPublicKey::from_spki(spki);
    match (read, der::public_key(spki)) {
        (Ok(key), Some((algorithm, contents))) => {
            let (expected, schemes): (_, &[u16]) = match algorithm {
                der::Algorithm::P256 => (PublicKeyAlgorithm::EcdsaP256, &[0x0403]),
                der::Algorithm::P384 => (PublicKeyAlgorithm::EcdsaP384, &[0x0503]),
                der::Algorithm::P521 => (PublicKeyAlgorithm::EcdsaP521, &[0x0603]),
                der::Algorithm::Ed25519 => (PublicKeyAlgorithm::Ed25519, &[0x0807]),
                // rsa_pss_rsae_*: a CertificateVerify has no PKCS1 v1.5.
                der::Algorithm::Rsa => (PublicKeyAlgorithm::Rsa, &[0x0804, 0x0805, 0x0806]),
            };
            assert_eq!(key.algorithm(), expected);
            assert_eq!(key.key(), contents);
            let fits = key
                .check_certificate_verify_scheme(SignatureScheme::new(scheme))
                .is_ok();
            assert_eq!(
                fits,
                schemes.contains(&scheme),
                "{expected:?} {scheme:#06x}"
            );
        }
        (Err(_), None) => {}
        (read, expected) => panic!("from_spki {read:?}, the reference {expected:?}"),
    }
}

fn log_key(key: &[u8]) {
    let log = CtLog::new(&AwsLcBackend, key, "operator", LogState::Usable);
    let allowed = matches!(
        der::public_key(key),
        Some((der::Algorithm::P256 | der::Algorithm::Rsa, _))
    );
    assert_eq!(log.is_ok(), allowed, "RFC 6962 §2.1.4: {log:?}");
}

fn edited_chain(input: &[u8]) {
    let [shape, rest @ ..] = input else { return };
    let mut chain = [LEAF.to_vec(), INTERMEDIATE.to_vec(), ROOT.to_vec()];
    for [which, op @ ..] in rest.as_chunks::<5>().0.iter().take(6) {
        edit(&mut chain[usize::from(*which) % 3], op);
    }
    let [leaf, intermediate, root] = &chain;
    let mut path: Vec<&[u8]> = vec![leaf, intermediate];
    let mut distrusted = None;
    let mut reshaped = true;
    match shape % 8 {
        1 => path = vec![leaf],
        2 => path.swap(0, 1),
        3 => distrusted = der::subject_and_key(LEAF).map(|(_, key)| key),
        4 => distrusted = der::subject_and_key(INTERMEDIATE).map(|(_, key)| key),
        5 => distrusted = der::subject_and_key(ROOT).map(|(_, key)| key),
        _ => reshaped = false,
    }
    let name = ServerTarget::from_host_name(NAMES[0]).unwrap();
    let Some(result) = verify(
        root,
        &path,
        &name,
        NOW,
        StaleLogListAction::Reject,
        distrusted,
    ) else {
        return;
    };
    let unchanged = leaf == LEAF && intermediate == INTERMEDIATE;
    match result {
        Ok(key) => {
            assert!(!reshaped, "shape {}", shape % 8);
            assert!(unchanged, "an edited certificate verifies");
            assert_eq!(
                der::subject_and_key(root),
                der::subject_and_key(ROOT),
                "an edited anchor verifies"
            );
            assert_eq!(key.algorithm(), PublicKeyAlgorithm::Rsa);
        }
        Err(()) => assert!(
            reshaped || !unchanged || root != ROOT,
            "the real chain fails"
        ),
    }
}

fn transparency(input: &[u8]) {
    let mut leaf = LEAF.to_vec();
    let (_, issuer) = der::subject_and_key(INTERMEDIATE).expect("the intermediate");
    let mut issuer_key = issuer.to_vec();
    for [which, op @ ..] in input.as_chunks::<5>().0.iter().take(6) {
        let target = if which % 8 == 0 {
            &mut issuer_key
        } else {
            &mut leaf
        };
        edit(target, op);
    }
    let result = Transparency::<AwsLcBackend>::check(
        &policy(StaleLogListAction::Reject),
        &AwsLcBackend,
        &leaf,
        &issuer_key,
        at(NOW),
    );
    match result {
        Ok(()) => {
            assert_eq!(issuer_key, issuer, "another issuer key is accepted");
            assert_eq!(
                der::precertificate(&leaf),
                der::precertificate(LEAF),
                "an edited precertificate is accepted"
            );
            let algorithm = der::signature_algorithm(LEAF).expect("the leaf");
            assert_eq!(
                der::signature_algorithm(&leaf),
                Some(algorithm),
                "a certificate that ends otherwise is accepted"
            );
        }
        Err(error) => assert!(
            leaf != LEAF || issuer_key != issuer,
            "the real certificate fails: {error:?}"
        ),
    }
}

fn clock_and_name(input: &[u8]) {
    let [a, b, c, d, stale, name @ ..] = input else {
        return;
    };
    // Around the validity of the leaf, a month or so to each side.
    let span = NOT_AFTER - NOT_BEFORE + 6_000_000;
    let now = NOT_BEFORE - 3_000_000 + u64::from(u32::from_be_bytes([*a, *b, *c, *d])) % span;
    let Ok(name) = core::str::from_utf8(name) else {
        return;
    };
    let Ok(target) = ServerTarget::from_host_name(name) else {
        return;
    };
    let when_stale = if stale & 1 == 0 {
        StaleLogListAction::Reject
    } else {
        StaleLogListAction::SkipCheck
    };
    let result =
        verify(ROOT, &[LEAF, INTERMEDIATE], &target, now, when_stale, None).expect("the anchor");
    let lower = name.to_ascii_lowercase();
    let matches = NAMES.contains(&lower.strip_suffix('.').unwrap_or(&lower));
    let skipped = stale & 1 == 1 && now > PUBLISHED + MAX_AGE;
    if result.is_ok() {
        assert!(matches, "{name:?} is accepted");
        assert!((NOT_BEFORE..=NOT_AFTER).contains(&now), "accepted at {now}");
        assert!(
            stale & 1 == 1 || now <= PUBLISHED + MAX_AGE,
            "accepted with a stale list at {now}"
        );
    } else {
        // Before the list was published the timestamps may be in the future.
        let current =
            (PUBLISHED..=PUBLISHED + MAX_AGE).contains(&now) || skipped && now <= NOT_AFTER;
        assert!(!(matches && current), "{name:?} fails at {now}");
    }
}

fn arbitrary_chain(mut input: &[u8]) {
    let mut chain = Vec::new();
    while let Some((len, rest)) = input.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len)).min(rest.len());
        let (certificate, rest) = rest.split_at(len);
        chain.push(certificate);
        input = rest;
        if chain.len() == 4 {
            break;
        }
    }
    let name = ServerTarget::from_host_name(NAMES[0]).unwrap();
    let result = verify(ROOT, &chain, &name, NOW, StaleLogListAction::Reject, None);
    if matches!(result, Some(Ok(_))) {
        assert!(
            chain.first() == Some(&LEAF) && chain.contains(&INTERMEDIATE),
            "a chain without the leaf and its issuer verifies"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, input @ ..] = data else { return };
    match mode % 6 {
        0 => {
            if let [a, b, spki @ ..] = input {
                keys(spki, u16::from_be_bytes([*a, *b]));
            }
        }
        1 => log_key(input),
        2 => edited_chain(input),
        3 => transparency(input),
        4 => clock_and_name(input),
        _ => arbitrary_chain(input),
    }
});
