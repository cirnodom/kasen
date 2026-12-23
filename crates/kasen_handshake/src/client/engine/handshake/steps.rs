use super::{
    ClientHandshake, ClientHandshakeCompletedState, ClientHandshakeSteps, ClientHelloWrittenState,
    EncryptedExtensionsReadState, HelloRetryRequestReadState, RetriedClientHelloWrittenState,
    ServerFinishedReadState, ServerHelloReadState, alert, finished, move_to, read_message,
    write_message,
};
use crate::{
    alert::CallsForAlert,
    client::{
        checks::{
            certificate::AuthenticatedServer,
            client_hello::{ClientHelloInput, client_hello},
            encrypted_extensions::{EncryptedExtensionsParts, ServerAuthentication},
            new_session_ticket::{TicketOrigin, check_post_handshake_message},
            server_hello::ServerReply,
        },
        engine::{
            ClientAlertError, ClientHandshakeCapability, EarlyDataOffered, EncryptedExtensionsRead,
            HelloRetryRequestRead, ServerFinishedRead, ServerHelloRead, ServerHelloReadOutcome,
            ServerIdentity, StepError,
        },
        handshake::ClientTransportExt as _,
        identity::ClientCertificateSelection,
        offering::{OfferAttempt, Offering},
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::CryptoLevel,
    handshake::HandshakeError,
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeType, ReceivedMessageType,
        certificate::{Certificate, CertificateList, codec::write_certificate},
        encode,
    },
    verify::CertificateVerifier,
};
use alloc::vec::Vec;
use bytes::Bytes;
use nitori_call::LentAccess;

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
        let ticket = tickets.take(&target, &take_scope);
        let input = ClientHelloInput {
            target,
            offer,
            transport_parameters: host.local(),
            application_protocols,
            ticket,
            early_data: settings.early_data,
        };

        // The first ClientHello.
        let hello = client_hello(backend, input, &clock).map_err(|error| alert(error.into()))?;
        write_message::<W, _>(host, &hello.encoded).await?;
        if let Some(offered) = &hello.early_data {
            key_log.log(
                KeyLogLabel::ClientEarlyTrafficSecret,
                hello.sent.offered().random(),
                offered.secret.0.as_bytes(),
            );
        }
        let state = ClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            attempt,
            sent: hello.sent,
        };
        Ok((hello.early_data, state))
    }

    async fn read_server_hello<W: ClientHandshakeCapability>(
        state: Self::ClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloReadOutcome<Self::HelloRetryRequestReadState, Self::ServerHelloReadState>,
        StepError<Self, W>,
    > {
        let ClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            attempt,
            sent,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let random = *sent.offered().random();
        match sent
            .check_reply(&message)
            .map_err(|error| alert(error.into()))?
        {
            ServerReply::ServerHello(accepted) => {
                drop(attempt);
                for (label, secret) in [
                    (
                        KeyLogLabel::ClientHandshakeTrafficSecret,
                        &accepted.keys.secrets.send,
                    ),
                    (
                        KeyLogLabel::ServerHandshakeTrafficSecret,
                        &accepted.keys.secrets.receive,
                    ),
                ] {
                    key_log.log(label, &random, secret.as_bytes());
                }
                let state = ServerHelloReadState {
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    limits,
                    retried_group: None,
                    server_hello: accepted.checked,
                };
                Ok(ServerHelloReadOutcome::ServerHello(accepted.keys, state))
            }
            ServerReply::HelloRetryRequest(retry) => {
                let group = retry.requested_group();
                let read = HelloRetryRequestRead {
                    cipher_suite: retry.cipher_suite(),
                    key_share_group: group.map(|group| group.algorithm()),
                    has_cookie: retry.has_cookie(),
                };
                let state = HelloRetryRequestReadState {
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    limits,
                    retried_group: group.map(|group| (attempt, group)),
                    retry,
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
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            retried_group,
            retry,
        } = state;
        let hello = retry
            .client_hello(&clock)
            .map_err(|error| alert(error.into()))?;
        write_message::<W, _>(host, &hello.encoded).await?;
        Ok(RetriedClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            retried_group,
            sent: hello.sent,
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
            limits,
            retried_group,
            sent,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let random = *sent.offered().random();
        let accepted = sent
            .check_server_hello(&message)
            .map_err(|error| alert(error.into()))?;
        key_log.log(
            KeyLogLabel::ClientHandshakeTrafficSecret,
            &random,
            accepted.keys.secrets.send.as_bytes(),
        );
        key_log.log(
            KeyLogLabel::ServerHandshakeTrafficSecret,
            &random,
            accepted.keys.secrets.receive.as_bytes(),
        );
        let state = ServerHelloReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            retried_group,
            server_hello: accepted.checked,
        };
        Ok((accepted.keys, state))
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
            limits,
            retried_group,
            server_hello,
        } = state;
        move_to::<W, _>(host, CryptoLevel::Handshake)?;
        let hash = Some(server_hello.suite().hash().algorithm());

        // EncryptedExtensions.
        let message = read_message::<W, _>(
            host,
            limits,
            hash,
            &[ReceivedMessageType::EncryptedExtensions],
        )
        .await?;
        let checked = server_hello
            .check_encrypted_extensions(&message)
            .map_err(|error| alert(error.into()))?;
        let suite = *checked.suite();
        let random = *checked.offered().random();
        let target = checked.offered().target().clone();
        let extensions = checked.into_parts();
        let store_scope = host
            .peer(&extensions.peer_transport_parameters)
            .map_err(|error| HandshakeError::Transport { source: error })?;
        let read = EncryptedExtensionsRead {
            application_protocol: extensions.application_protocol.clone(),
            early_data: extensions.early_data,
        };
        let state = EncryptedExtensionsReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            limits,
            retried_group,
            store_scope,
            suite,
            random,
            target,
            extensions,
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
        let origin = TicketOrigin {
            suite: suite.suite(),
            application_protocol: selected_protocol,
            transport_parameters: peer_parameters,
            identity: ticket_identity,
            authenticated_at,
        };

        // The tickets the server sends.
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
            let checked = check_post_handshake_message(&message).map_err(HandshakeError::from)?;
            let Some(ticket) = checked else {
                continue;
            };
            tickets.store(
                &target,
                &store_scope,
                ticket.stored_ticket(&resumption, &origin, clock.now()),
            );
        }
    }
}
