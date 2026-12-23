//! A client's side of the key schedule (RFC 9846 §7.1) with SHA-256, written
//! out here apart from the crate, for the clients these tests write by hand:
//! the crate hands out no secret before it has checked a ServerHello.

use nitori_crypto::{
    ExpandLength, Hash, HashAlgorithm, Hkdf as _, Hmac, RunningHash as _, Secret, Supported,
};
use nitori_crypto_aws_lc::AwsLcBackend;

/// The length of SHA-256.
const LEN: u8 = 32;

fn sha256() -> Supported<AwsLcBackend, HashAlgorithm> {
    Hash::hash_algorithm(&AwsLcBackend, HashAlgorithm::Sha256).unwrap()
}

fn hash(bytes: &[u8]) -> Vec<u8> {
    let mut hash = Hash::start(&AwsLcBackend, sha256());
    hash.update(bytes);
    hash.finish().as_bytes().to_vec()
}

/// HKDF-Expand-Label to the length of the hash.
fn expand_label(secret: &Secret, label: &[u8], context: &[u8]) -> Secret {
    let mut info = vec![0, LEN, 6 + label.len() as u8];
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    AwsLcBackend.expand(sha256(), secret, &[&info], ExpandLength::new(LEN).unwrap())
}

fn extract(salt: &[u8], ikm: &[u8]) -> Secret {
    AwsLcBackend.extract(sha256(), salt, ikm)
}

/// The verify_data of a Finished, or a PSK binder, for the secret `base` over
/// the messages of `transcript`.
fn verify_data(base: &Secret, transcript: &Transcript) -> Vec<u8> {
    let key = expand_label(base, b"finished", &[]);
    let mac = Hmac::sign(&AwsLcBackend, sha256(), key.as_bytes(), &transcript.hash());
    mac.as_bytes().to_vec()
}

/// The handshake messages so far, as they go into the transcript.
#[derive(Clone)]
pub(super) struct Transcript(Vec<u8>);

impl Transcript {
    /// An empty transcript.
    pub(super) fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds the bytes of a message, or of a part of one.
    pub(super) fn add(mut self, message: &[u8]) -> Self {
        self.0.extend_from_slice(message);
        self
    }

    /// Replaces the first ClientHello, which the transcript holds alone, with
    /// the message_hash message that stands for it, and adds the
    /// HelloRetryRequest.
    pub(super) fn retry(self, hello_retry_request: &[u8]) -> Self {
        let mut message = vec![254, 0, 0, LEN];
        message.extend_from_slice(&self.hash());
        Self(message).add(hello_retry_request)
    }

    /// The hash of the messages.
    pub(super) fn hash(&self) -> Vec<u8> {
        hash(&self.0)
    }

    /// The binder of the resumption PSK `psk` over the transcript so far, the
    /// ClientHello up to its binders.
    pub(super) fn binder(&self, psk: &[u8]) -> Vec<u8> {
        let early = extract(&[0; LEN as usize], psk);
        verify_data(&expand_label(&early, b"res binder", &hash(&[])), self)
    }

    /// The Handshake traffic secrets of a handshake without a PSK, from the
    /// shared secret, with the ServerHello the last message.
    pub(super) fn handshake_secrets(&self, shared: &[u8]) -> HandshakeSecrets {
        let zeros = [0; LEN as usize];
        let early = extract(&zeros, &zeros);
        let derived = expand_label(&early, b"derived", &hash(&[]));
        let handshake = extract(derived.as_bytes(), shared);
        HandshakeSecrets {
            client: expand_label(&handshake, b"c hs traffic", &self.hash()),
            server: expand_label(&handshake, b"s hs traffic", &self.hash()),
        }
    }
}

/// The Handshake traffic secrets, from which the Finished messages come.
pub(super) struct HandshakeSecrets {
    client: Secret,
    server: Secret,
}

impl HandshakeSecrets {
    /// The server's Finished message after the messages of `transcript`.
    pub(super) fn server_finished(&self, transcript: &Transcript) -> Vec<u8> {
        finished(&self.server, transcript)
    }

    /// The client's Finished message after the messages of `transcript`.
    pub(super) fn client_finished(&self, transcript: &Transcript) -> Vec<u8> {
        finished(&self.client, transcript)
    }
}

fn finished(base: &Secret, transcript: &Transcript) -> Vec<u8> {
    let mut message = vec![20, 0, 0, LEN];
    message.extend_from_slice(&verify_data(base, transcript));
    message
}
