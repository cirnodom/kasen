use super::{
    key_schedule::{HandshakeSecrets, Transcript},
    *,
};
use kasen_handshake::message::certificate_verify::codec::read_certificate_verify;
use nitori_crypto::SignatureVerify as _;

/// A client written out with a key schedule of its own, for a ClientHello the
/// client does not send: one that may leave out
/// psk_key_exchange_modes or server_name, or have
/// signature_algorithms_cert. It offers one suite, one group and Ed25519,
/// verifies the server as the client does and writes its Finished; what
/// the server sends after that stays on the wire.
pub(super) struct ScriptedClient {
    psk_modes: bool,
    server_name: bool,
    certificate_schemes: Option<Vec<SignatureScheme>>,
    step: ScriptedStep,
}

/// What a [`ScriptedClient`] waits for.
enum ScriptedStep {
    /// Nothing: its ClientHello is still to write.
    Start,
    /// The ServerHello, with the transcript and the started exchange.
    ServerHello(Transcript, <AwsLcBackend as KeyExchange>::Started),
    /// EncryptedExtensions to the server's Finished.
    ServerFlight(Transcript, HandshakeSecrets),
    /// Nothing: it wrote its Finished.
    Done,
}

impl ScriptedClient {
    fn new(psk_modes: bool) -> Self {
        Self {
            psk_modes,
            server_name: true,
            certificate_schemes: None,
            step: ScriptedStep::Start,
        }
    }

    /// The client whose signature_algorithms_cert, if any, has `schemes`.
    pub(super) fn with_certificate_schemes(schemes: Option<Vec<SignatureScheme>>) -> Self {
        Self {
            certificate_schemes: schemes,
            ..Self::new(true)
        }
    }

    /// The client whose ClientHello has no server_name.
    pub(super) fn without_server_name() -> Self {
        Self {
            server_name: false,
            ..Self::new(true)
        }
    }

    pub(super) fn poll(&mut self, wire: &mut Wire) -> Poll<ControlFlow<(), ()>> {
        let backend = AwsLcBackend;
        match core::mem::replace(&mut self.step, ScriptedStep::Done) {
            ScriptedStep::Start => {
                let group = backend.named_group(NamedGroup::X25519).unwrap();
                let exchange = KeyExchange::start(&backend, group).unwrap();
                let hello = self.hello(exchange.share().as_bytes());
                let mut encoded = Vec::new();
                write_client_hello(&mut encoded, &hello);
                wire.client.output.levels[index(CryptoLevel::Initial)].extend_from_slice(&encoded);
                let transcript = Transcript::new().add(&encoded);
                self.step = ScriptedStep::ServerHello(transcript, exchange);
                Poll::Ready(ControlFlow::Continue(()))
            }
            ScriptedStep::ServerHello(transcript, exchange) => {
                let Some([server_hello]) =
                    take_messages(&mut wire.client.input, CryptoLevel::Initial)
                else {
                    self.step = ScriptedStep::ServerHello(transcript, exchange);
                    return Poll::Pending;
                };
                let ServerHelloMessage::ServerHello(reply) =
                    read_server_hello_message(&mut server_hello.as_slice()).unwrap()
                else {
                    panic!("a HelloRetryRequest for the one group offered");
                };
                let shared = exchange
                    .complete(reply.key_share().unwrap().key_exchange())
                    .unwrap();
                let transcript = transcript.add(&server_hello);
                let secrets = transcript.handshake_secrets(shared.as_bytes());
                self.step = ScriptedStep::ServerFlight(transcript, secrets);
                Poll::Ready(ControlFlow::Continue(()))
            }
            ScriptedStep::ServerFlight(transcript, secrets) => {
                let Some(
                    [
                        encrypted_extensions,
                        certificate,
                        certificate_verify,
                        finished,
                    ],
                ) = take_messages(&mut wire.client.input, CryptoLevel::Handshake)
                else {
                    self.step = ScriptedStep::ServerFlight(transcript, secrets);
                    return Poll::Pending;
                };
                let transcript = transcript.add(&encrypted_extensions).add(&certificate);
                verify_server_signature(&certificate_verify, &transcript.hash());
                let transcript = transcript.add(&certificate_verify);
                assert_eq!(finished, secrets.server_finished(&transcript));
                let finished = secrets.client_finished(&transcript.add(&finished));
                wire.client.output.levels[index(CryptoLevel::Handshake)]
                    .extend_from_slice(&finished);
                Poll::Ready(ControlFlow::Break(()))
            }
            ScriptedStep::Done => Poll::Pending,
        }
    }

    /// The ClientHello, with psk_key_exchange_modes naming psk_dhe_ke when
    /// `psk_modes`, server_name when `server_name`, and
    /// signature_algorithms_cert with `certificate_schemes`.
    fn hello(&self, share: &[u8]) -> ClientHello<Bytes> {
        let mut extensions = vec![
            ClientHelloExtension::SupportedVersions(
                CodePointList::new(vec![ProtocolVersion::TLS_1_3]).unwrap(),
            ),
            ClientHelloExtension::SupportedGroups(
                CodePointList::new(vec![NamedGroup::X25519]).unwrap(),
            ),
            ClientHelloExtension::SignatureAlgorithms(
                CodePointList::new(vec![SignatureScheme::ED25519]).unwrap(),
            ),
            ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                ProtocolNameList::new(vec![h3()]).unwrap(),
            ),
            ClientHelloExtension::KeyShare(
                ClientShares::new(vec![
                    KeyShareEntry::new(NamedGroup::X25519, Bytes::copy_from_slice(share)).unwrap(),
                ])
                .unwrap(),
            ),
            ClientHelloExtension::QuicTransportParameters(
                OpaqueData::new(Bytes::from_static(b"client parameters")).unwrap(),
            ),
        ];
        if let Some(schemes) = &self.certificate_schemes {
            extensions.push(ClientHelloExtension::SignatureAlgorithmsCert(
                CodePointList::new(schemes.clone()).unwrap(),
            ));
        }
        if self.server_name {
            extensions.push(ClientHelloExtension::ServerName(
                ServerName::new(Bytes::from_static(b"example.com")).unwrap(),
            ));
        }
        if self.psk_modes {
            extensions.push(ClientHelloExtension::PskKeyExchangeModes(
                ByteCodePointList::new(vec![PskKeyExchangeMode::PSK_DHE_KE]).unwrap(),
            ));
        }
        ClientHello::new(
            ProtocolVersion::TLS_1_2,
            HelloRandom([7; 32]),
            LegacySessionId::EMPTY,
            CodePointList::new(vec![CipherSuite::TLS_AES_128_GCM_SHA256]).unwrap(),
            extensions,
        )
        .unwrap()
    }
}

/// Checks the server's CertificateVerify over the transcript of hash
/// `transcript_hash` with the key of its leaf certificate (RFC 9846 §4.5.2).
fn verify_server_signature(certificate_verify: &[u8], transcript_hash: &[u8]) {
    let message = read_certificate_verify(&mut { certificate_verify }).unwrap();
    let mut content = vec![0x20; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    content.extend_from_slice(transcript_hash);
    let scheme = AwsLcBackend.signature_scheme(message.algorithm()).unwrap();
    AwsLcBackend
        .verify(scheme, leaf_key().key(), &content, message.signature())
        .unwrap();
}

#[test]
fn a_client_that_does_not_name_psk_dhe_ke_gets_no_tickets() {
    // With psk_dhe_ke the same client gets the table's two tickets, so the
    // client is not what keeps them away.
    for (psk_modes, tickets) in [(true, 2), (false, 0)] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(&endpoints),
            MessageLimits::default()
        )));
        let mut client = ScriptedClient::new(psk_modes);
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| client.poll(wire),
            unchanged,
        );
        assert!(
            matches!(run.server_end, Some(Ok(()))),
            "psk_modes {psk_modes}"
        );
        assert!(run.client_end.is_some());
        assert!(matches!(
            run.server_events.last(),
            Some(ServerEvent::Completed(ServerHandshakeCompleted { .. }))
        ));
        assert_eq!(
            wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
            tickets,
            "psk_modes {psk_modes}"
        );
        // The handshake is over at its own level, tickets or not.
        assert_eq!(wire.server.input.current, CryptoLevel::OneRtt);
        assert_eq!(wire.server.output.current, CryptoLevel::OneRtt);
    }
}

/// RFC 9001 §4.1.3: bytes left at Handshake end the connection, also when
/// there is no ticket to issue.
#[test]
fn bytes_after_the_clients_finished_fail_through_the_connection() {
    for psk_modes in [true, false] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(&endpoints),
            MessageLimits::default()
        )));
        let mut client = ScriptedClient::new(psk_modes);
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| client.poll(wire),
            |from, level, bytes: &mut Vec<u8>| {
                if from == Sender::Client && level == CryptoLevel::Handshake {
                    bytes.push(HandshakeType::FINISHED.get());
                }
            },
        );
        let Some(Err(error)) = run.server_end else {
            panic!("the server did not fail: psk_modes {psk_modes}")
        };
        assert_eq!(
            error.transport(),
            Some(&Fault::Unread(CryptoLevel::Handshake)),
            "psk_modes {psk_modes}"
        );
    }
}
