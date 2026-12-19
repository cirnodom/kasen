use super::{
    AlertOf, HelloRetryRequestWrittenState, RetriedClientHelloReadState,
    ServerFinishedWrittenState, ServerHandshake, ServerHandshakeCompletedState,
    ServerHandshakeSteps, ServerHelloWrittenState, check_hello, finish_server_hello, move_to,
    read_message, write_message,
};
use crate::{
    alert::CallsForAlert,
    cipher_suite::SupportedSuite,
    clock::Clock,
    crypto::TlsCrypto,
    engine::{CryptoLevel, encode},
    extension::early_data::MaxEarlyDataSize,
    key_log::{KeyLog, KeyLogLabel},
    message::{
        ReceivedMessageType,
        certificate::{Certificate, CertificateEntry, CertificateList, codec::write_certificate},
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension, TicketLifetime, TicketNonce,
            codec::write_new_session_ticket,
        },
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, codec::write_hello_retry_request,
        },
    },
    role::Server,
    schedule::{OneRttSendTrafficSecret, Transcript},
    server::{
        choice::{ClientOffer, ParameterChoice},
        engine::{
            FirstClientHello, HelloRetryRequestWritten, RequiredExtension, ServerAlertError,
            ServerHandshakeCapability, ServerHandshakeCompleted, ServerHelloWriteOutcome,
            ServerHelloWritten, StepError, TicketIssueError, TicketWriteOutcome, alert,
            check_session_id,
        },
        identity::CertificateSelection,
        layers::{AcceptedHello, HelloLayers},
        peer::PeerAuthentication,
        targets::TargetSelection,
        ticket::{Issuing, Resumable, TicketPolicy, TicketSlot, remaining_resumption_seconds},
    },
    version::ProtocolVersion,
};
use alloc::{vec, vec::Vec};
use bytes::Bytes;
use nitori_call::LentAccess;
use nitori_crypto::Random;

impl<B, N, K, L, S, P, Q, Z, G> ServerHandshakeSteps for ServerHandshake<B, N, K, L, S, P, Q, Z, G>
where
    B: TlsCrypto + Clone,
    N: ParameterChoice<B, <S as TargetSelection>::Target>,
    K: TicketPolicy<<S as TargetSelection>::Target>,
    L: HelloLayers,
    L::Error: CallsForAlert,
    S: TargetSelection,
    S::Error: CallsForAlert,
    S::Target: Clone + PartialEq,
    P: CertificateSelection<<S as TargetSelection>::Target>,
    Q: PeerAuthentication<<S as TargetSelection>::Target, Request = !>,
    Z: Clock,
    G: KeyLog,
{
    type Crypto = B;
    type Target = S::Target;
    type AlertError = AlertOf<L, S, P>;
    type TicketIssueError = TicketIssueError<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>;
    type HelloRetryRequestWrittenState =
        HelloRetryRequestWrittenState<B, K, L, P, Q, Z, AcceptedHello<L::State>, S::Target, G>;
    type RetriedClientHelloReadState =
        RetriedClientHelloReadState<B, K, P, Q, Z, AcceptedHello<L::State>, S::Target, G>;
    type ServerHelloWrittenState =
        ServerHelloWrittenState<B, K, P, Q, Z, AcceptedHello<L::State>, S::Target, G>;
    type ServerFinishedWrittenState = ServerFinishedWrittenState<B, K, Z, S::Target>;
    type ServerHandshakeCompletedState = ServerHandshakeCompletedState<B, K::Issuing, Z>;

    async fn write_server_hello<W: ServerHandshakeCapability<S::Target>>(
        self,
        first: FirstClientHello,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloWriteOutcome<
            S::Target,
            Self::HelloRetryRequestWrittenState,
            Self::ServerHelloWrittenState,
        >,
        StepError<Self, W>,
    > {
        let Self {
            backend,
            choice,
            tickets,
            layers,
            targets,
            identity,
            peer,
            clock,
            key_log,
            settings,
        } = self;

        // The layers of the first ClientHello, the target and the parameters.
        let hello = AcceptedHello::from_first(first, ());
        let accepted = layers
            .open(hello, None)
            .await
            .map_err(|source| alert(ServerAlertError::Layers { source }))?;
        check_hello(accepted.client_hello()).map_err(alert)?;
        let selected = targets
            .select(accepted.client_hello())
            .await
            .map_err(|source| alert(ServerAlertError::Target { source }))?;
        if !selected.protocol_offered(accepted.client_hello()) {
            return Err(alert(ServerAlertError::ProtocolNotOffered));
        }
        let (chosen, needs_retry) = {
            let offer = ClientOffer::from_client_hello(accepted.client_hello());
            let chosen = choice
                .choose(&backend, &offer, &selected)
                .map_err(|source| alert(ServerAlertError::NoCommonParameters { source }))?;
            if !offer.cipher_suites().contains(&chosen.suite().suite())
                || !offer
                    .supported_groups()
                    .contains(&chosen.group().algorithm())
            {
                return Err(alert(ServerAlertError::ChoiceNotOffered));
            }
            (chosen, !offer.has_key_share(chosen.group().algorithm()))
        };
        let suite: SupportedSuite<B> = chosen.suite();
        let group = chosen.group();

        if needs_retry {
            let retry = HelloRetryRequest::new(
                ProtocolVersion::TLS_1_2,
                *accepted.client_hello().legacy_session_id(),
                suite.suite(),
                vec![
                    HelloRetryRequestExtension::<Bytes>::SupportedVersions(
                        ProtocolVersion::TLS_1_3,
                    ),
                    HelloRetryRequestExtension::KeyShare(group.algorithm()),
                ],
            )
            // invariant: two short extensions fit the block.
            .expect("a HelloRetryRequest of two extensions");
            let encoded = encode(retry.encoded_len(), |sink| {
                write_hello_retry_request(sink, &retry)
            });
            write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
            let transcript = Transcript::<Server, B>::new(&backend, suite.hash())
                .add(accepted.encoded().encoded())
                .retry(&encoded);
            let written = HelloRetryRequestWritten {
                cipher_suite: suite.suite(),
                key_share_group: group.algorithm(),
                selected: selected.clone(),
            };
            let state = HelloRetryRequestWrittenState {
                backend,
                tickets,
                layers,
                identity,
                peer,
                clock,
                key_log,
                settings,
                first_accepted: accepted,
                selected,
                suite,
                group,
                transcript,
            };
            Ok(ServerHelloWriteOutcome::HelloRetryRequest(written, state))
        } else {
            let transcript = Transcript::<Server, B>::new(&backend, suite.hash());
            let (written, state) = finish_server_hello::<B, K, L, S, P, Q, Z, G, W>(
                host, backend, tickets, identity, peer, clock, key_log, settings, accepted,
                selected, suite, group, transcript, false,
            )
            .await?;
            Ok(ServerHelloWriteOutcome::ServerHello(written, state))
        }
    }

    async fn read_retried_client_hello<W: ServerHandshakeCapability<S::Target>>(
        state: Self::HelloRetryRequestWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloReadState, StepError<Self, W>> {
        let HelloRetryRequestWrittenState {
            backend,
            tickets,
            layers,
            identity,
            peer,
            clock,
            key_log,
            settings,
            first_accepted,
            selected,
            suite,
            group,
            transcript,
        } = state;
        let second = read_message::<S::Target, W, _, _, _>(
            host,
            settings.limits,
            None,
            &[ReceivedMessageType::ClientHello],
        )
        .await?;
        let hello = AcceptedHello::decode(second, ())
            .map_err(|source| alert(ServerAlertError::ClientHello { source }))?;
        check_session_id(hello.client_hello())?;
        let accepted = layers
            .open(hello, Some(&first_accepted))
            .await
            .map_err(|source| alert(ServerAlertError::Layers { source }))?;
        let hello = accepted.client_hello();
        check_hello(hello).map_err(alert)?;
        let offer = ClientOffer::from_client_hello(hello);
        if !offer.cipher_suites().contains(&suite.suite())
            || !offer.supported_groups().contains(&group.algorithm())
        {
            return Err(alert(ServerAlertError::RetryOffer));
        }
        if offer.key_share_groups() != [group.algorithm()] {
            return Err(alert(ServerAlertError::RetryKeyShare));
        }
        if !selected.protocol_offered(hello) {
            return Err(alert(ServerAlertError::ProtocolNotOffered));
        }
        Ok(RetriedClientHelloReadState {
            backend,
            tickets,
            identity,
            peer,
            clock,
            key_log,
            settings,
            accepted,
            selected,
            suite,
            group,
            transcript,
        })
    }

    async fn write_retried_server_hello<W: ServerHandshakeCapability<S::Target>>(
        state: Self::RetriedClientHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloWritten<S::Target>, Self::ServerHelloWrittenState), StepError<Self, W>>
    {
        let RetriedClientHelloReadState {
            backend,
            tickets,
            identity,
            peer,
            clock,
            key_log,
            settings,
            accepted,
            selected,
            suite,
            group,
            transcript,
        } = state;
        finish_server_hello::<B, K, L, S, P, Q, Z, G, W>(
            host, backend, tickets, identity, peer, clock, key_log, settings, accepted, selected,
            suite, group, transcript, true,
        )
        .await
    }

    async fn write_server_finished<W: ServerHandshakeCapability<S::Target>>(
        state: Self::ServerHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(OneRttSendTrafficSecret, Self::ServerFinishedWrittenState), StepError<Self, W>>
    {
        let ServerHelloWrittenState {
            backend,
            tickets,
            identity,
            peer,
            clock,
            key_log,
            limits,
            max_resumption_lifetime,
            accepted,
            selected,
            suite,
            negotiated,
            early_data,
            resumed,
            resumed_authenticated_at,
            psk_dhe,
            handshake,
        } = state;
        move_to::<S::Target, W, _>(host, CryptoLevel::Handshake)?;
        let hello = accepted.client_hello();
        // EncryptedExtensions.
        let mut extensions = Vec::new();
        if let Some(protocol) = &selected.application_protocol {
            extensions.push(
                EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol.clone()),
            );
        }
        if early_data {
            extensions.push(EncryptedExtensionsExtension::EarlyData);
        }
        extensions.push(EncryptedExtensionsExtension::QuicTransportParameters(
            negotiated.local.clone(),
        ));
        let encrypted = EncryptedExtensions::new(extensions)
            .map_err(|source| alert(ServerAlertError::EncryptedExtensions { source }))?;
        let encoded = encode(encrypted.encoded_len(), |sink| {
            write_encrypted_extensions(sink, &encrypted)
        });
        write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
        let mut handshake = handshake.add(&encoded);

        // Certificate and CertificateVerify, unless the PSK authenticates.
        if !resumed {
            if let Some(never) = peer.request(&selected) {
                match never {}
            }
            let offered =
                hello
                    .signature_algorithms()
                    .ok_or(alert(ServerAlertError::MissingExtension {
                        extension: RequiredExtension::SignatureAlgorithms,
                    }))?;
            let presented = identity
                .select(&selected, offered.as_slice())
                .map_err(|source| alert(ServerAlertError::NoCommonScheme { source }))?;
            let entries = presented
                .certificates()
                .iter()
                .map(|certificate| CertificateEntry::new(certificate.clone(), Vec::new()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| alert(ServerAlertError::CertificateEntry { source }))?;
            let certificate = Certificate::new(Bytes::new(), CertificateList::X509(entries))
                .map_err(|source| alert(ServerAlertError::Certificate { source }))?;
            let encoded = encode(certificate.encoded_len(), |sink| {
                write_certificate(sink, &certificate)
            });
            write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
            handshake = handshake.add(&encoded);
            let content = handshake.certificate_verify_content();
            let signature = presented
                .sign(content.as_bytes())
                .await
                .map_err(|source| alert(ServerAlertError::Signing { source }))?;
            let verify = CertificateVerify::new(
                presented.scheme(),
                Bytes::copy_from_slice(signature.as_bytes()),
            )
            .map_err(|source| alert(ServerAlertError::SignatureLength { source }))?;
            let encoded = encode(verify.encoded_len(), |sink| {
                write_certificate_verify(sink, &verify)
            });
            write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
            handshake = handshake.add(&encoded);
        }

        // The server's Finished, then the client's.
        let (main, finished, one_rtt_send) = handshake.server_finished();
        let client_random = hello.random();
        key_log.log(
            KeyLogLabel::ClientTrafficSecret0,
            client_random,
            main.client_traffic_secret().as_bytes(),
        );
        key_log.log(
            KeyLogLabel::ServerTrafficSecret0,
            client_random,
            one_rtt_send.0.as_bytes(),
        );
        key_log.log(
            KeyLogLabel::ExporterSecret,
            client_random,
            main.exporter_secret(),
        );
        write_message::<S::Target, W, _, _, _>(host, finished.encoded()).await?;
        let state = ServerFinishedWrittenState {
            backend,
            tickets,
            clock,
            limits,
            max_resumption_lifetime,
            selected,
            suite,
            local: negotiated.local,
            resumption_scope: negotiated.resumption_scope,
            resumed,
            resumed_authenticated_at,
            psk_dhe,
            main,
        };
        Ok((one_rtt_send, state))
    }

    async fn read_client_finished<W: ServerHandshakeCapability<S::Target>>(
        state: Self::ServerFinishedWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (
            ServerHandshakeCompleted<B, S::Target>,
            Self::ServerHandshakeCompletedState,
        ),
        StepError<Self, W>,
    > {
        let ServerFinishedWrittenState {
            backend,
            tickets,
            clock,
            limits,
            max_resumption_lifetime,
            selected,
            suite,
            local,
            resumption_scope,
            resumed,
            resumed_authenticated_at,
            psk_dhe,
            main,
        } = state;
        let received = read_message::<S::Target, W, _, _, _>(
            host,
            limits,
            Some(suite.hash().algorithm()),
            &[ReceivedMessageType::Finished],
        )
        .await?;
        let (resumption, completed) = main
            .client_finished(&received)
            .map_err(|source| alert(ServerAlertError::Finished { source }))?;
        let authenticated_at = resumed_authenticated_at.unwrap_or_else(|| clock.now());
        let session = psk_dhe.then(|| Resumable {
            suite: suite.suite(),
            application_protocol: selected.application_protocol.clone(),
            target: selected.target.clone(),
            transport_parameters: local.data().clone(),
            scope: resumption_scope,
            authenticated_at,
        });
        let issuing = session.as_ref().map(|session| tickets.issuing(session));
        let completed = ServerHandshakeCompleted {
            one_rtt_receive: completed.one_rtt_receive,
            exporter: completed.exporter,
            selected,
            resumed,
        };
        let state = ServerHandshakeCompletedState {
            backend,
            clock,
            max_resumption_lifetime,
            authenticated_at,
            moved_to_one_rtt: false,
            issuing,
            count: 0,
            resumption,
        };
        Ok((completed, state))
    }

    async fn write_next_ticket<W: ServerHandshakeCapability<S::Target>>(
        mut state: Self::ServerHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        Option<(
            TicketWriteOutcome<Self::TicketIssueError>,
            Self::ServerHandshakeCompletedState,
        )>,
        StepError<Self, W>,
    > {
        if !state.moved_to_one_rtt {
            move_to::<S::Target, W, _>(host, CryptoLevel::OneRtt)?;
            state.moved_to_one_rtt = true;
        }
        loop {
            if remaining_resumption_seconds(
                state.authenticated_at,
                state.clock.now(),
                state.max_resumption_lifetime,
            )
            .is_none()
            {
                return Ok(None);
            }
            let Some(slot) = (match state.issuing.as_mut() {
                Some(issuing) => issuing.next().await,
                None => return Ok(None),
            }) else {
                return Ok(None);
            };
            // invariant: eight bytes are within the 255 of a nonce.
            let nonce = TicketNonce::new(Bytes::copy_from_slice(&state.count.to_be_bytes()))
                .expect("an eight-byte nonce");
            state.count += 1;
            let ticket_age_add = match Random::random(&state.backend) {
                Ok(bytes) => u32::from_be_bytes(bytes),
                Err(source) => {
                    return Ok(Some((
                        TicketWriteOutcome::Failed(TicketIssueError::Random { source }),
                        state,
                    )));
                }
            };
            let ticket = match slot
                .seal(state.resumption.ticket_psk(&nonce), &nonce, ticket_age_add)
                .await
            {
                Ok(ticket) => ticket,
                Err(source) => {
                    return Ok(Some((
                        TicketWriteOutcome::Failed(TicketIssueError::Seal { source }),
                        state,
                    )));
                }
            };
            if ticket.lifetime().seconds() == 0 {
                continue;
            }
            let Some(remaining_secs) = remaining_resumption_seconds(
                state.authenticated_at,
                state.clock.now(),
                state.max_resumption_lifetime,
            ) else {
                return Ok(None);
            };
            let lifetime = if ticket.lifetime().seconds() > remaining_secs {
                // invariant: `remaining_secs <= TicketLifetime::MAX.seconds()`.
                TicketLifetime::new(remaining_secs)
                    .expect("remaining seconds within TicketLifetime::MAX")
            } else {
                ticket.lifetime()
            };
            let mut extensions = Vec::new();
            if ticket.early_data() {
                extensions.push(NewSessionTicketExtension::EarlyData(MaxEarlyDataSize::QUIC));
            }
            let message = NewSessionTicket::new(
                lifetime,
                ticket_age_add,
                nonce,
                ticket.ticket().clone(),
                extensions,
            )
            // invariant: `Ticket` holds 1 to 65535 bytes, and one extension fits
            // the block.
            .expect("a NewSessionTicket of a ticket");
            let encoded = encode(message.encoded_len(), |sink| {
                write_new_session_ticket(sink, &message)
            });
            write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
            return Ok(Some((TicketWriteOutcome::Issued, state)));
        }
    }
}
