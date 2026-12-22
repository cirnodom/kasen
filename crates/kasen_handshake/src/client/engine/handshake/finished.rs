// Expand both Finished steps in the same ClientHandshakeSteps implementation
// so they share its associated types and bounds.
macro_rules! steps {
    () => {
        async fn read_server_finished<W: ClientHandshakeCapability>(
            state: Self::EncryptedExtensionsReadState,
            host: &mut impl LentAccess<Family = W>,
        ) -> Result<(ServerFinishedRead<B>, Self::ServerFinishedReadState), StepError<Self, W>> {
            let EncryptedExtensionsReadState {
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
            } = state;
            let hash = Some(suite.hash().algorithm());
            let EncryptedExtensionsParts {
                authentication,
                application_protocol: selected_protocol,
                early_data: _,
                peer_transport_parameters: peer_parameters,
            } = extensions;

            // The server authenticates, by certificate or by PSK.
            let (authenticated, identity, resumed_at, certificate_requested) = match authentication
            {
                ServerAuthentication::Certificate(awaiting) => {
                    let message = read_message::<W, _>(
                        host,
                        limits,
                        hash,
                        &[
                            ReceivedMessageType::CertificateRequest,
                            ReceivedMessageType::Certificate,
                        ],
                    )
                    .await?;
                    let awaiting =
                        if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                            let requested = awaiting
                                .certificate_request(&message)
                                .map_err(|error| alert(error.into()))?;
                            if let Some(never) = certificates.select(&target, requested.request()) {
                                match never {}
                            }
                            let message = read_message::<W, _>(
                                host,
                                limits,
                                hash,
                                &[ReceivedMessageType::Certificate],
                            )
                            .await?;
                            requested.certificate(&verifier, &message).await
                        } else {
                            awaiting.certificate(&verifier, &message).await
                        }
                        .map_err(|error| alert(error.into()))?;
                    let message = read_message::<W, _>(
                        host,
                        limits,
                        hash,
                        &[ReceivedMessageType::CertificateVerify],
                    )
                    .await?;
                    let AuthenticatedServer {
                        handshake,
                        identity,
                        certificate_requested,
                    } = awaiting
                        .certificate_verify(&message)
                        .map_err(|error| alert(error.into()))?;
                    (
                        handshake,
                        ServerIdentity::Verified(identity),
                        None,
                        certificate_requested,
                    )
                }
                ServerAuthentication::Resumed {
                    handshake,
                    identity,
                    authenticated_at,
                } => (
                    handshake,
                    ServerIdentity::Resumed(identity),
                    Some(authenticated_at),
                    false,
                ),
            };

            // The server's Finished.
            let message =
                read_message::<W, _>(host, limits, hash, &[ReceivedMessageType::Finished]).await?;
            let (master, one_rtt) = authenticated
                .server_finished(&message)
                .map_err(|source| alert(ClientAlertError::Finished { source }))?;
            if let Some((attempt, supported)) = retried_group {
                attempt.retried(supported);
            }
            key_log.log(
                KeyLogLabel::ClientTrafficSecret0,
                &random,
                one_rtt.send.as_bytes(),
            );
            key_log.log(
                KeyLogLabel::ServerTrafficSecret0,
                &random,
                one_rtt.receive.as_bytes(),
            );
            master.log_exporter_secret(&key_log, &random);
            let exporter = master.exporter();
            let ticket_identity = match &identity {
                ServerIdentity::Verified(key) | ServerIdentity::Resumed(key) => key.clone(),
            };
            // A resumed connection keeps the time of the authentication.
            let authenticated_at = resumed_at.unwrap_or_else(|| clock.now());
            let read = ServerFinishedRead {
                secrets: one_rtt,
                exporter,
                identity,
            };
            let state = ServerFinishedReadState {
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
                certificate_requested,
                master,
            };
            Ok((read, state))
        }

        async fn write_client_finished<W: ClientHandshakeCapability>(
            state: Self::ServerFinishedReadState,
            host: &mut impl LentAccess<Family = W>,
        ) -> Result<Self::ClientHandshakeCompletedState, StepError<Self, W>> {
            let ServerFinishedReadState {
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
                certificate_requested,
                mut master,
            } = state;
            if certificate_requested {
                let certificate = Certificate::new(Bytes::new(), CertificateList::X509(Vec::new()))
                    // invariant: an empty context and an empty list fit.
                    .expect("an empty Certificate");
                let encoded = encode(certificate.encoded_len(), |sink| {
                    write_certificate(sink, &certificate)
                });
                write_message::<W, _>(host, &encoded).await?;
                master = master.add(&encoded);
            }
            let (resumption, finished) = master.client_finished();
            write_message::<W, _>(host, finished.encoded()).await?;
            Ok(ClientHandshakeCompletedState {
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
            })
        }
    };
}

pub(super) use steps;
