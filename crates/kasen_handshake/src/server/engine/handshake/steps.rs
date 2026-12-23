use super::{
    AlertOf, HelloRetryRequestWrittenState, RetriedClientHelloReadState,
    ServerFinishedWrittenState, ServerHandshake, ServerHandshakeCompletedState,
    ServerHandshakeSteps, ServerHelloWrittenState, finish_server_hello, move_to, read_message,
    write_message,
};
use crate::{
    alert::CallsForAlert,
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::CryptoLevel,
    extension::early_data::MaxEarlyDataSize,
    key_log::{KeyLog, KeyLogLabel},
    message::{
        ReceivedMessageType,
        certificate::{Certificate, CertificateEntry, CertificateList, codec::write_certificate},
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
        encode,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension, TicketNonce,
            codec::write_new_session_ticket,
        },
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, codec::write_hello_retry_request,
        },
    },
    schedule::OneRttSendTrafficSecret,
    server::{
        choice::ParameterChoice,
        engine::{
            FirstClientHello, HelloRetryRequestWritten, ServerAlertError,
            ServerHandshakeCapability, ServerHandshakeCompleted, ServerHelloWriteOutcome,
            ServerHelloWritten, StepError, TicketIssueError, TicketWriteOutcome, alert,
            check_session_id,
        },
        hello::CheckedClientHello,
        identity::CertificateSelection,
        layers::{AcceptedHello, HelloLayers},
        peer::PeerAuthentication,
        selection::{Selection, SelectionOutcome},
        targets::TargetSelection,
        ticket::{Issuing, RemainingResumption, Resumable, TicketPolicy, TicketSlot},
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
        HelloRetryRequestWrittenState<B, K, L, P, Q, Z, L::State, S::Target, G>;
    type RetriedClientHelloReadState =
        RetriedClientHelloReadState<B, K, P, Q, Z, L::State, S::Target, G>;
    type ServerHelloWrittenState = ServerHelloWrittenState<B, K, P, Q, Z, L::State, S::Target, G>;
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
        let hello = CheckedClientHello::check(accepted)?;
        let selected = targets
            .select(hello.client_hello())
            .await
            .map_err(|source| alert(ServerAlertError::Target { source }))?;
        match Selection::check(&backend, hello, selected, &choice)
            .map_err(|source| alert(source.into()))?
        {
            SelectionOutcome::Retry(request) => {
                let retry = HelloRetryRequest::new(
                    ProtocolVersion::TLS_1_2,
                    *request.hello().client_hello().legacy_session_id(),
                    request.suite().suite(),
                    vec![
                        HelloRetryRequestExtension::<Bytes>::SupportedVersions(
                            ProtocolVersion::TLS_1_3,
                        ),
                        HelloRetryRequestExtension::KeyShare(request.group().algorithm()),
                    ],
                )
                // invariant: two short extensions fit the block.
                .expect("a HelloRetryRequest of two extensions");
                let encoded = encode(retry.encoded_len(), |sink| {
                    write_hello_retry_request(sink, &retry)
                });
                write_message::<S::Target, W, _, _, _>(host, &encoded).await?;
                let written = HelloRetryRequestWritten {
                    cipher_suite: request.suite().suite(),
                    key_share_group: request.group().algorithm(),
                    selected: request.selected().clone(),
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
                    retry: request,
                    retry_message: encoded,
                };
                Ok(ServerHelloWriteOutcome::HelloRetryRequest(written, state))
            }
            SelectionOutcome::Selected(selection) => {
                let (written, state) = finish_server_hello::<B, K, L, S, P, Q, Z, G, W>(
                    host, backend, tickets, identity, peer, clock, key_log, settings, selection,
                )
                .await?;
                Ok(ServerHelloWriteOutcome::ServerHello(written, state))
            }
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
            retry,
            retry_message,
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
            .open(hello, Some(retry.hello().accepted()))
            .await
            .map_err(|source| alert(ServerAlertError::Layers { source }))?;
        let selection = retry
            .check_retried(&retry_message, CheckedClientHello::check(accepted)?)
            .map_err(|source| alert(source.into()))?;
        Ok(RetriedClientHelloReadState {
            backend,
            tickets,
            identity,
            peer,
            clock,
            key_log,
            settings,
            selection,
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
            selection,
        } = state;
        finish_server_hello::<B, K, L, S, P, Q, Z, G, W>(
            host, backend, tickets, identity, peer, clock, key_log, settings, selection,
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
            hello,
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
            let offered = hello
                .signature_algorithms()
                .map_err(|source| alert(source.into()))?;
            let presented = identity
                .select(&selected, offered)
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
        let client_random = hello.client_hello().random();
        main.log_client_traffic_secret(&key_log, client_random);
        key_log.log(
            KeyLogLabel::ServerTrafficSecret0,
            client_random,
            one_rtt_send.0.as_bytes(),
        );
        main.log_exporter_secret(&key_log, client_random);
        write_message::<S::Target, W, _, _, _>(host, finished.encoded()).await?;
        let state = ServerFinishedWrittenState {
            backend,
            tickets,
            clock,
            limits,
            max_resumption_lifetime,
            selected: selected.clone(),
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
            if RemainingResumption::at(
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
            let Some(remaining) = RemainingResumption::at(
                state.authenticated_at,
                state.clock.now(),
                state.max_resumption_lifetime,
            ) else {
                return Ok(None);
            };
            let lifetime = remaining.cap(ticket.lifetime());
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
