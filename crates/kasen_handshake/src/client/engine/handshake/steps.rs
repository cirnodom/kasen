use super::{
    ClientHandshake, ClientHandshakeCompletedState, ClientHandshakeSteps, ClientHelloWrittenState,
    EarlyOffer, EncryptedExtensionsReadState, HelloChain, HelloParts, HelloRetryRequestReadState,
    OfferedTicket, RetriedClientHelloWrittenState, ServerFinishedReadState, ServerHelloChain,
    ServerHelloReadState, alert, bind, check_extensions, check_version, client_hello_extensions,
    finish_read_server_hello, finished, move_to, offered_suite, read_message, ticket_age,
    write_message,
};
use crate::{
    alert::CallsForAlert,
    client::{
        engine::{
            ClientAlertError, ClientHandshakeCapability, ClientTransportExt as _, EarlyDataOffered,
            EarlyDataOutcome, EncryptedExtensionsRead, HelloRetryRequestRead, ServerFinishedRead,
            ServerHelloRead, ServerHelloReadOutcome, ServerIdentity, StepError, stored_ticket,
        },
        identity::ClientCertificateSelection,
        offering::{OfferAttempt, Offering},
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    engine::{CryptoLevel, HandshakeError, MaxEarlyDataSizeError, ProtocolViolationError, encode},
    extension::{
        BlockEntry, ExtensionType, alpn::ProtocolName, cookie::Cookie, pre_shared_key::PskIndex,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeType, HelloRandom, LegacySessionId, ReceivedMessageType,
        certificate::{
            Certificate, CertificateFormat, CertificateList,
            codec::{read_certificate, write_certificate},
        },
        certificate_request::codec::read_certificate_request,
        certificate_verify::codec::read_certificate_verify,
        client_hello::codec::write_client_hello,
        encrypted_extensions::{EncryptedExtensionsExtension, codec::read_encrypted_extensions},
        new_session_ticket::{NewSessionTicketExtension, codec::read_new_session_ticket},
        server_hello::{
            HelloRetryRequestExtension, ServerHelloMessage, codec::read_server_hello_message,
        },
    },
    role::Client,
    schedule::{Authentication, CertificateVerifyError, Transcript},
    verify::CertificateVerifier,
};
use alloc::{vec, vec::Vec};
use bytes::Bytes;
use nitori_call::LentAccess;
use nitori_crypto::{KeyExchange, Random};

impl<B, F, K, V, P, Z, G> ClientHandshakeSteps for ClientHandshake<B, F, K, V, P, Z, G>
where
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    P: ClientCertificateSelection<Presented = !>,
    Z: Clock,
    G: KeyLog,
{
    type Crypto = B;
    type AlertError = ClientAlertError<V::Error>;
    type ClientHelloWrittenState = ClientHelloWrittenState<B, K, V, P, Z, F::Attempt, G>;
    type HelloRetryRequestReadState = HelloRetryRequestReadState<B, K, V, P, Z, F::Attempt, G>;
    type RetriedClientHelloWrittenState =
        RetriedClientHelloWrittenState<B, K, V, P, Z, F::Attempt, G>;
    type ServerHelloReadState = ServerHelloReadState<B, K, V, P, Z, F::Attempt, G>;
    type EncryptedExtensionsReadState = EncryptedExtensionsReadState<B, K, V, P, Z, F::Attempt, G>;
    type ServerFinishedReadState = ServerFinishedReadState<B, K, Z>;
    type ClientHandshakeCompletedState = ClientHandshakeCompletedState<B, K, Z>;

    async fn write_client_hello<W: ClientHandshakeCapability>(
        self,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(Option<EarlyDataOffered>, Self::ClientHelloWrittenState), StepError<Self, W>> {
        let Self {
            backend,
            offering,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            settings,
        } = self;
        let limits = settings.limits;

        // What to offer, and the ticket.
        let (offer, attempt) = offering
            .offer(&backend, &target, &verifier.support())
            .map_err(|source| alert(ClientAlertError::Offer { source }))?;
        let take_scope = host.resumption_scope();
        let ticket = tickets.take(&target, &take_scope).and_then(|ticket| {
            let hash = offer
                .suites()
                .iter()
                .find(|suite| Some(suite.hash().algorithm()) == ticket.suite.hash())?
                .hash();
            Some(OfferedTicket { ticket, hash })
        });
        let zero_rtt_suite = ticket.as_ref().and_then(|offered| {
            let ticket = &offered.ticket;
            let protocol_offered = match (&ticket.application_protocol, &application_protocols) {
                (None, None) => true,
                (Some(protocol), Some(protocols)) => protocols
                    .names()
                    .iter()
                    .any(|name| name.name().as_ref() == protocol.name().as_ref()),
                _ => false,
            };
            (settings.early_data && ticket.early_data && protocol_offered)
                .then(|| {
                    offer
                        .suites()
                        .iter()
                        .find(|suite| suite.suite() == ticket.suite)
                        .copied()
                })
                .flatten()
        });
        let exchanges = offer
            .key_share_groups()
            .iter()
            .map(|&group| KeyExchange::start(&backend, group))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| alert(ClientAlertError::KeyGeneration { source }))?;
        let random: [u8; 32] = Random::random(&backend)
            .map_err(|source| alert(ClientAlertError::Random { source }))?;
        let transport_parameters = host.local();
        let random = HelloRandom(random);
        let parts = HelloParts {
            target: &target,
            offer: &offer,
            transport_parameters: &transport_parameters,
            application_protocols: application_protocols.as_ref(),
            random,
        };

        // The first ClientHello.
        let hello = parts
            .hello(
                &exchanges,
                None,
                zero_rtt_suite.is_some(),
                ticket.as_ref().map(|offered| {
                    (
                        &offered.ticket,
                        offered.hash.algorithm(),
                        ticket_age(offered, &clock),
                    )
                }),
            )
            .map_err(alert)?;
        let offered_extensions = client_hello_extensions(&hello);
        let (first, psk) = match &ticket {
            Some(offered) => {
                let (encoded, chain) = bind(
                    &hello,
                    Transcript::<Client, B>::new(&backend, offered.hash),
                    Some(offered),
                );
                (
                    encoded,
                    match chain {
                        HelloChain::Psk(early) => Some(early),
                        HelloChain::Plain(_) => None,
                    },
                )
            }
            None => (
                encode(hello.encoded_len(), |sink| write_client_hello(sink, &hello)),
                None,
            ),
        };
        write_message::<W, _>(host, &first).await?;
        let offered = match (zero_rtt_suite, &psk, &ticket) {
            (Some(suite), Some(early), Some(offered)) => Some(EarlyDataOffered {
                aead: suite.aead(),
                secret: early.early_send(),
                transport_parameters: offered.ticket.transport_parameters.clone(),
                application_protocol: offered.ticket.application_protocol.clone(),
            }),
            _ => None,
        };
        if let Some(offered) = &offered {
            key_log.log(
                KeyLogLabel::ClientEarlyTrafficSecret,
                &random,
                offered.secret.0.as_bytes(),
            );
        }
        let state = ClientHelloWrittenState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            attempt,
            ticket,
            exchanges,
            transport_parameters,
            random,
            first_hello: first,
            psk,
            offered_extensions,
            early_offered: offered.is_some(),
        };
        Ok((offered, state))
    }

    async fn read_server_hello<W: ClientHandshakeCapability>(
        state: Self::ClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloReadOutcome<Self::HelloRetryRequestReadState, Self::ServerHelloReadState>,
        StepError<Self, W>,
    > {
        let ClientHelloWrittenState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            attempt,
            ticket,
            mut exchanges,
            transport_parameters,
            random,
            first_hello,
            psk,
            offered_extensions,
            early_offered,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let reply = read_server_hello_message(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::ServerHello { source }))?;
        match reply {
            ServerHelloMessage::ServerHello(server_hello) => {
                drop(attempt);
                let early = if early_offered {
                    EarlyOffer::Offered
                } else {
                    EarlyOffer::NotOffered
                };
                let (read, state) = finish_read_server_hello::<B, K, V, P, Z, F::Attempt, G, W>(
                    server_hello,
                    message.into_encoded(),
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    random,
                    target,
                    application_protocols,
                    limits,
                    offer,
                    ticket,
                    exchanges,
                    offered_extensions,
                    None,
                    early,
                    ServerHelloChain::First {
                        backend: &backend,
                        hello: first_hello,
                        psk,
                    },
                    None,
                )?;
                Ok(ServerHelloReadOutcome::ServerHello(read, state))
            }
            ServerHelloMessage::HelloRetryRequest(retry) => {
                drop(psk);
                check_version::<V::Error, W>(retry.extensions().iter().find_map(|extension| {
                    match extension {
                        HelloRetryRequestExtension::SupportedVersions(version) => Some(*version),
                        _ => None,
                    }
                }))?;
                check_extensions::<V::Error, W>(
                    retry.extensions().iter().map(BlockEntry::extension_type),
                    &offered_extensions,
                    Some(ExtensionType::COOKIE),
                )?;
                if retry.legacy_session_id_echo() != &LegacySessionId::EMPTY {
                    return Err(alert(ClientAlertError::SessionIdEcho));
                }
                let suite = offered_suite::<_, V::Error, W>(&offer, retry.cipher_suite())?;
                let cookie = retry.cookie().map(|cookie| {
                    // invariant: `cookie` was validated when `HelloRetryRequest` was decoded.
                    Cookie::new(Bytes::copy_from_slice(cookie.cookie())).expect("a valid cookie")
                });
                let key_share_group = retry.key_share();
                let retried_group = match key_share_group {
                    Some(group) => {
                        let supported = offer
                            .groups()
                            .iter()
                            .find(|offered| offered.algorithm() == group)
                            .copied()
                            .filter(|offered| !offer.key_share_groups().contains(offered))
                            .ok_or(alert(ClientAlertError::RetryGroup { group }))?;
                        exchanges.clear();
                        Some((attempt, supported))
                    }
                    None if cookie.is_none() => {
                        return Err(alert(ClientAlertError::RetryWithoutChange));
                    }
                    None => None,
                };
                let transcript = Transcript::<Client, B>::new(&backend, suite.hash())
                    .add(&first_hello)
                    .retry(message.encoded());
                let read = HelloRetryRequestRead {
                    cipher_suite: suite.suite(),
                    key_share_group,
                    has_cookie: cookie.is_some(),
                };
                let state = HelloRetryRequestReadState {
                    backend,
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    target,
                    application_protocols,
                    limits,
                    offer,
                    ticket,
                    exchanges,
                    transport_parameters,
                    random,
                    suite,
                    cookie,
                    retried_group,
                    transcript,
                    early_offered,
                };
                Ok(ServerHelloReadOutcome::HelloRetryRequest(read, state))
            }
        }
    }

    async fn write_retry_client_hello<W: ClientHandshakeCapability>(
        state: Self::HelloRetryRequestReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloWrittenState, StepError<Self, W>> {
        let HelloRetryRequestReadState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            mut exchanges,
            transport_parameters,
            random,
            suite,
            cookie,
            retried_group,
            transcript,
            early_offered,
        } = state;
        if let Some((_, supported)) = &retried_group {
            exchanges = vec![
                KeyExchange::start(&backend, *supported)
                    .map_err(|source| alert(ClientAlertError::KeyGeneration { source }))?,
            ];
        }
        let ticket = ticket.filter(|offered| offered.hash.algorithm() == suite.hash().algorithm());
        let parts = HelloParts {
            target: &target,
            offer: &offer,
            transport_parameters: &transport_parameters,
            application_protocols: application_protocols.as_ref(),
            random,
        };
        let hello = parts
            .hello(
                &exchanges,
                cookie.as_ref(),
                false,
                ticket.as_ref().map(|offered| {
                    (
                        &offered.ticket,
                        offered.hash.algorithm(),
                        ticket_age(offered, &clock),
                    )
                }),
            )
            .map_err(alert)?;
        let offered_extensions = client_hello_extensions(&hello);
        let (second, chain) = bind(&hello, transcript, ticket.as_ref());
        write_message::<W, _>(host, &second).await?;
        Ok(RetriedClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            retry_suite: suite.suite(),
            chain,
            retried_group,
            early_offered,
        })
    }

    async fn read_retried_server_hello<W: ClientHandshakeCapability>(
        state: Self::RetriedClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloRead, Self::ServerHelloReadState), StepError<Self, W>> {
        let RetriedClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            retry_suite,
            chain,
            retried_group,
            early_offered,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let reply = read_server_hello_message(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::ServerHello { source }))?;
        let server_hello = match reply {
            ServerHelloMessage::ServerHello(server_hello) => server_hello,
            ServerHelloMessage::HelloRetryRequest(_) => {
                return Err(alert(ClientAlertError::SecondRetry));
            }
        };
        let early = if early_offered {
            EarlyOffer::Withdrawn
        } else {
            EarlyOffer::NotOffered
        };
        finish_read_server_hello::<B, K, V, P, Z, F::Attempt, G, W>(
            server_hello,
            message.into_encoded(),
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            Some(retry_suite),
            early,
            ServerHelloChain::Second(chain),
            retried_group,
        )
    }

    async fn read_encrypted_extensions<W: ClientHandshakeCapability>(
        state: Self::ServerHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(EncryptedExtensionsRead, Self::EncryptedExtensionsReadState), StepError<Self, W>>
    {
        let ServerHelloReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            suite,
            selected_psk,
            early,
            offered_extensions,
            retried_group,
            handshake,
        } = state;
        move_to::<W, _>(host, CryptoLevel::Handshake)?;
        let hash = Some(suite.hash().algorithm());

        // EncryptedExtensions.
        let message = read_message::<W, _>(
            host,
            limits,
            hash,
            &[ReceivedMessageType::EncryptedExtensions],
        )
        .await?;
        let extensions = read_encrypted_extensions(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::EncryptedExtensions { source }))?;
        check_extensions::<V::Error, W>(
            extensions
                .extensions()
                .iter()
                .map(BlockEntry::extension_type),
            &offered_extensions,
            None,
        )?;
        let peer_parameters = Bytes::copy_from_slice(
            extensions
                .quic_transport_parameters()
                .ok_or(alert(ClientAlertError::MissingTransportParameters))?,
        );
        let selected_protocol =
            extensions
                .extensions()
                .iter()
                .find_map(|extension| match extension {
                    EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol) => {
                        Some(
                            // invariant: `protocol.name()` was already validated as a `ProtocolName`.
                            ProtocolName::new(Bytes::copy_from_slice(protocol.name()))
                                .expect("a valid protocol name"),
                        )
                    }
                    _ => None,
                });
        match (&application_protocols, &selected_protocol) {
            (None, None) => {}
            // `check_extensions` already rejects ALPN when unoffered; keep this
            // arm explicit alongside the protocol match.
            (None, Some(_)) => {
                return Err(alert(ClientAlertError::Unsolicited {
                    extension: ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
                }));
            }
            (Some(_), None) => return Err(alert(ClientAlertError::NoApplicationProtocol)),
            (Some(protocols), Some(selected)) => {
                if !protocols
                    .names()
                    .iter()
                    .any(|name| name.name().as_ref() == selected.name().as_ref())
                {
                    return Err(alert(ClientAlertError::UnofferedProtocol));
                }
            }
        }
        let early_accepted = extensions
            .extensions()
            .iter()
            .any(|extension| matches!(extension, EncryptedExtensionsExtension::EarlyData));
        let early_data = match (early, early_accepted) {
            (EarlyOffer::NotOffered, false) => EarlyDataOutcome::NotOffered,
            // `check_extensions` already rejects `early_data` when unoffered
            // (including after HRR withdrawal); keep this arm explicit in the
            // early-data state match.
            (EarlyOffer::NotOffered | EarlyOffer::Withdrawn, true) => {
                return Err(alert(ClientAlertError::Unsolicited {
                    extension: ExtensionType::EARLY_DATA,
                }));
            }
            (EarlyOffer::Offered, true) if selected_psk != Some(PskIndex::new(0)) => {
                return Err(alert(ClientAlertError::EarlyDataWithoutPsk));
            }
            (EarlyOffer::Offered, true) => {
                // invariant: `EarlyOffer::Offered` is only produced when a ticket was offered.
                let offered_ticket = ticket.as_ref().expect("the ticket of the offered 0-RTT");
                if suite.suite() != offered_ticket.ticket.suite {
                    return Err(alert(ClientAlertError::EarlyDataCipherSuite {
                        suite: suite.suite(),
                    }));
                }
                if selected_protocol != offered_ticket.ticket.application_protocol {
                    return Err(alert(ClientAlertError::EarlyDataApplicationProtocol));
                }
                EarlyDataOutcome::Accepted
            }
            (EarlyOffer::Offered | EarlyOffer::Withdrawn, false) => EarlyDataOutcome::Rejected,
        };
        let store_scope = host
            .peer(&peer_parameters)
            .map_err(|error| HandshakeError::Transport { source: error })?;
        let handshake = handshake.add(message.encoded());
        let read = EncryptedExtensionsRead {
            application_protocol: selected_protocol.clone(),
            early_data,
        };
        let state = EncryptedExtensionsReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            limits,
            offer,
            ticket,
            suite,
            offered_extensions,
            retried_group,
            handshake,
            selected_protocol,
            peer_parameters,
            store_scope,
        };
        Ok((read, state))
    }

    finished::steps!();

    async fn read_tickets<W: ClientHandshakeCapability>(
        state: Self::ClientHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<!, StepError<Self, W>> {
        let ClientHandshakeCompletedState {
            tickets,
            clock,
            target,
            limits,
            suite,
            selected_protocol,
            peer_parameters,
            store_scope,
            ticket_identity,
            authenticated_at,
            resumption,
        } = state;
        move_to::<W, _>(host, CryptoLevel::OneRtt)?;
        let hash = Some(suite.hash().algorithm());

        // The tickets the server sends. A CertificateRequest asks for
        // post-handshake authentication, which QUIC forbids (RFC 9001 §4.4).
        loop {
            let message = read_message::<W, _>(
                host,
                limits,
                hash,
                &[
                    ReceivedMessageType::NewSessionTicket,
                    ReceivedMessageType::CertificateRequest,
                ],
            )
            .await?;
            if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                return Err(HandshakeError::ProtocolViolation {
                    source: ProtocolViolationError::PostHandshakeCertificateRequest,
                });
            }
            let received = read_new_session_ticket(&mut message.encoded().clone())
                .map_err(|source| alert(ClientAlertError::NewSessionTicket { source }))?;
            let early_data =
                match received
                    .extensions()
                    .iter()
                    .find_map(|extension| match extension {
                        NewSessionTicketExtension::EarlyData(size) => Some(*size),
                        NewSessionTicketExtension::Unknown(_) => None,
                    }) {
                    Some(size) => {
                        MaxEarlyDataSizeError::check(size).map_err(|source| {
                            HandshakeError::ProtocolViolation {
                                source: source.into(),
                            }
                        })?;
                        true
                    }
                    None => false,
                };
            if received.ticket_lifetime().seconds() == 0 {
                continue;
            }
            tickets.store(
                &target,
                &store_scope,
                stored_ticket(
                    &received,
                    &resumption,
                    suite.suite(),
                    clock.now(),
                    authenticated_at,
                    early_data,
                    selected_protocol.as_ref(),
                    &peer_parameters,
                    &ticket_identity,
                ),
            );
        }
    }
}
