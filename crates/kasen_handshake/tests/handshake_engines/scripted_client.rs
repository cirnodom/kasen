use super::*;

/// A client written out with the transcript chain, for a ClientHello the
/// client engine does not send: one that may leave out
/// psk_key_exchange_modes. It offers one suite, one group and Ed25519,
/// verifies the server as the engine does and writes its Finished; what
/// the server sends after that stays on the wire.
struct ScriptedClient {
    psk_modes: bool,
    step: ScriptedStep,
}

/// What a [`ScriptedClient`] waits for.
enum ScriptedStep {
    /// Nothing: its ClientHello is still to write.
    Start,
    /// The ServerHello, with the transcript and the started exchange.
    ServerHello(
        Transcript<Client, AwsLcBackend>,
        <AwsLcBackend as KeyExchange>::Started,
    ),
    /// EncryptedExtensions to the server's Finished.
    ServerFlight(HandshakeSecret<Client, AwsLcBackend>),
    /// Nothing: it wrote its Finished.
    Done,
}

impl ScriptedClient {
    fn new(psk_modes: bool) -> Self {
        Self {
            psk_modes,
            step: ScriptedStep::Start,
        }
    }

    fn poll(&mut self, wire: &mut Wire) -> Poll<ControlFlow<(), ()>> {
        let backend = AwsLcBackend;
        match core::mem::replace(&mut self.step, ScriptedStep::Done) {
            ScriptedStep::Start => {
                let group = backend.named_group(NamedGroup::X25519).unwrap();
                let exchange = KeyExchange::start(&backend, group).unwrap();
                let hello = self.hello(exchange.share().as_bytes());
                let mut encoded = Vec::new();
                write_client_hello(&mut encoded, &hello);
                wire.client.output.levels[index(CryptoLevel::Initial)].extend_from_slice(&encoded);
                let hash = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
                let transcript = Transcript::new(&backend, hash).add(&encoded);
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
                let (handshake, _) = transcript
                    .early_secret()
                    .server_hello(shared, &server_hello, None)
                    .unwrap();
                self.step = ScriptedStep::ServerFlight(handshake);
                Poll::Ready(ControlFlow::Continue(()))
            }
            ScriptedStep::ServerFlight(handshake) => {
                let Some(
                    [
                        encrypted_extensions,
                        certificate,
                        certificate_verify,
                        finished,
                    ],
                ) = take_messages(&mut wire.client.input, CryptoLevel::Handshake)
                else {
                    self.step = ScriptedStep::ServerFlight(handshake);
                    return Poll::Pending;
                };
                let Authentication::Certificate(awaiting) =
                    handshake.add(&encrypted_extensions).authentication()
                else {
                    panic!("resumed without offering a ticket");
                };
                let (main, _) = awaiting
                    .add(&certificate)
                    .verify_certificate_verify(&whole(&certificate_verify), leaf_key().key())
                    .unwrap()
                    .server_finished(&whole(&finished))
                    .unwrap();
                let (_, finished) = main.client_finished();
                wire.client.output.levels[index(CryptoLevel::Handshake)]
                    .extend_from_slice(finished.encoded());
                Poll::Ready(ControlFlow::Break(()))
            }
            ScriptedStep::Done => Poll::Pending,
        }
    }

    /// The ClientHello, with psk_key_exchange_modes naming psk_dhe_ke when
    /// `psk_modes`.
    fn hello(&self, share: &[u8]) -> ClientHello<Bytes> {
        let mut extensions = vec![
            ClientHelloExtension::ServerName(
                ServerName::new(Bytes::from_static(b"example.com")).unwrap(),
            ),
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

#[test]
fn a_client_that_does_not_name_psk_dhe_ke_gets_no_tickets() {
    // With psk_dhe_ke the same client gets the table's two tickets, so the
    // client is not what keeps them away.
    for (psk_modes, tickets) in [(true, 2), (false, 0)] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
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
        let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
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
