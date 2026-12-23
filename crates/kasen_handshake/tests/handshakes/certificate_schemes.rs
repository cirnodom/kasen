//! The schemes a server picks its chain by (RFC 9846 §4.3.3, §4.5.1.2).

use super::{scripted_client::ScriptedClient, *};
use kasen_handshake::server::{
    identity::{CertificateSelection, NoCommonSchemeError, Presented},
    targets::SelectedTarget,
};
use nitori_crypto::SigningKey;

/// The schemes one selection was asked with.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    offered: Vec<SignatureScheme>,
    certificates: Vec<SignatureScheme>,
}

/// Selects as `inner` does, and records what it was asked.
struct Recording<P> {
    inner: P,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl<T, K: SigningKey, P: CertificateSelection<T, Key = K>> CertificateSelection<T>
    for Recording<P>
{
    type Key = K;

    fn select(
        &self,
        selected: &SelectedTarget<T>,
        offered: &[SignatureScheme],
        certificate_schemes: &[SignatureScheme],
    ) -> Result<Presented<'_, K>, NoCommonSchemeError> {
        self.asked.lock().unwrap().push(Asked {
            offered: offered.to_vec(),
            certificates: certificate_schemes.to_vec(),
        });
        self.inner.select(selected, offered, certificate_schemes)
    }
}

/// The schemes of signature_algorithms_cert, or without it those of
/// signature_algorithms. A chain that none of them signed is still presented.
#[test]
fn a_selection_is_given_the_schemes_for_the_signatures_in_certificates() {
    let offered = vec![SignatureScheme::ED25519];
    let others = vec![
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
    ];
    for (sent, given) in [(None, &offered), (Some(others.clone()), &others)] {
        let endpoints = Endpoints::new();
        let asked = Arc::default();
        let identity = Recording {
            inner: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
            asked: Arc::clone(&asked),
        };
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(
                &endpoints,
                PassThroughLayers,
                sni_targets(&endpoints),
                identity
            ),
            MessageLimits::default()
        )));
        let mut client = ScriptedClient::with_certificate_schemes(sent);
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| client.poll(wire),
            unchanged,
        );
        assert!(matches!(run.server_end, Some(Ok(()))));
        assert_eq!(
            *asked.lock().unwrap(),
            [Asked {
                offered: offered.clone(),
                certificates: given.clone(),
            }]
        );
    }
}
