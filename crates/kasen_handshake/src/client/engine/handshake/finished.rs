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
            } = state;
            let hash = Some(suite.hash().algorithm());

            // The server authenticates, by certificate or by PSK.
            let (authenticated, identity, requested) = match handshake.authentication() {
                Authentication::Certificate(mut authentication) => {
                    let mut message = read_message::<W, _>(
                        host,
                        limits,
                        hash,
                        &[
                            ReceivedMessageType::CertificateRequest,
                            ReceivedMessageType::Certificate,
                        ],
                    )
                    .await?;
                    let mut requested = None;
                    if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                        let request = read_certificate_request(&mut message.encoded().clone())
                            .map_err(|source| {
                                alert(ClientAlertError::CertificateRequest { source })
                            })?;
                        if !request.certificate_request_context().is_empty() {
                            return Err(alert(ClientAlertError::CertificateRequestContext));
                        }
                        if let Some(never) = certificates.select(&target, &request) {
                            match never {}
                        }
                        requested = Some(Bytes::copy_from_slice(
                            request.certificate_request_context(),
                        ));
                        authentication = authentication.add(message.encoded());
                        message = read_message::<W, _>(
                            host,
                            limits,
                            hash,
                            &[ReceivedMessageType::Certificate],
                        )
                        .await?;
                    }
                    let certificate =
                        read_certificate(&mut message.encoded().clone(), CertificateFormat::X509)
                            .map_err(|source| alert(ClientAlertError::Certificate { source }))?;
                    if !certificate.certificate_request_context().is_empty() {
                        return Err(alert(ClientAlertError::CertificateContext));
                    }
                    for entry in certificate.certificates().entries() {
                        check_extensions::<V::Error, W>(
                            entry.extensions().iter().map(BlockEntry::extension_type),
                            &offered_extensions,
                            None,
                        )?;
                    }
                    let leaf = verifier
                        .verify(&target, certificate.certificates().entries())
                        .await
                        .map_err(|source| alert(ClientAlertError::Verify { source }))?;
                    let authentication = authentication.add(message.encoded());
                    let message = read_message::<W, _>(
                        host,
                        limits,
                        hash,
                        &[ReceivedMessageType::CertificateVerify],
                    )
                    .await?;
                    let verify = read_certificate_verify(&mut message.encoded().clone()).map_err(
                        |source| {
                            alert(ClientAlertError::CertificateVerify {
                                source: CertificateVerifyError::Read { source },
                            })
                        },
                    )?;
                    let scheme = verify.algorithm();
                    if !offer
                        .signature_schemes()
                        .iter()
                        .any(|offered| offered.algorithm() == scheme)
                    {
                        return Err(alert(ClientAlertError::UnofferedScheme { scheme }));
                    }
                    leaf.check_certificate_verify_scheme(scheme)
                        .map_err(|source| alert(ClientAlertError::SchemeKey { source }))?;
                    let authenticated = authentication
                        .verify_certificate_verify(&message, leaf.key())
                        .map_err(|source| alert(ClientAlertError::CertificateVerify { source }))?;
                    (authenticated, ServerIdentity::Verified(leaf), requested)
                }
                Authentication::Resumed(authenticated) => {
                    // invariant: the server authenticates with a PSK only when it
                    // selected the offered one, which has a ticket.
                    let ticket = ticket.as_ref().expect("the ticket of the selected PSK");
                    (
                        authenticated,
                        ServerIdentity::Resumed(ticket.ticket.identity.clone()),
                        None,
                    )
                }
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
            key_log.log(
                KeyLogLabel::ExporterSecret,
                &random,
                master.exporter_secret(),
            );
            let exporter = master.exporter();
            let (ticket_identity, authenticated_at) = match &identity {
                ServerIdentity::Verified(key) => (key.clone(), clock.now()),
                ServerIdentity::Resumed(key) => {
                    // invariant: `ServerIdentity::Resumed` comes from `ticket`.
                    let ticket = ticket.as_ref().expect("the ticket of the selected PSK");
                    (key.clone(), ticket.ticket.authenticated_at)
                }
            };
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
                requested,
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
                requested,
                mut master,
            } = state;
            if let Some(context) = requested {
                let certificate = Certificate::new(context, CertificateList::X509(Vec::new()))
                    // invariant: a context read from a CertificateRequest fits.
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
