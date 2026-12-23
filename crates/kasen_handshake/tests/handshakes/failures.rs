use super::*;

#[test]
fn a_changed_server_finished_fails_with_decrypt_error() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            flip_last(bytes, HandshakeType::FINISHED);
        }
    });
    let end = connection.client_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ClientAlertError::Finished {
            source: FinishedError::Mismatch
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::DECRYPT_ERROR);
    assert!(connection.server_end.is_none());
}

#[test]
fn a_changed_client_finished_fails_with_decrypt_error() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client && level == CryptoLevel::Handshake {
            flip_last(bytes, HandshakeType::FINISHED);
        }
    });
    let end = connection.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::Finished {
            source: FinishedError::Mismatch
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::DECRYPT_ERROR);
    // The server completes nothing.
    assert!(!connection.server_events.iter().any(|event| matches!(
        event,
        ServerEvent::Completed(ServerHandshakeCompleted { .. })
    )));
}

#[test]
fn a_changed_signature_fails_with_decrypt_error() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server {
            flip_last(bytes, HandshakeType::CERTIFICATE_VERIFY);
        }
    });
    let end = connection.client_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ClientAlertError::CertificateVerify {
            source: ServerSignatureError::CertificateVerify {
                source: CertificateVerifyError::Signature { .. }
            }
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::DECRYPT_ERROR);
}

#[test]
fn a_scheme_that_does_not_fit_the_key_fails_with_illegal_parameter() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server {
            for (found, range) in messages(bytes) {
                if found == HandshakeType::CERTIFICATE_VERIFY {
                    // ecdsa_secp256r1_sha256, which the client offers, for
                    // the Ed25519 key of the certificate.
                    bytes[range.start + 4..range.start + 6].copy_from_slice(&[0x04, 0x03]);
                }
            }
        }
    });
    let end = connection.client_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ClientAlertError::CertificateVerify {
            source: ServerSignatureError::SchemeKey { .. }
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn without_a_common_application_protocol_the_server_fails() {
    let mut endpoints = Endpoints::new();
    endpoints.server_protocols = vec![ProtocolName::new(Bytes::from_static(b"h2")).unwrap()];
    let connection = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert_eq!(
        alert_of(connection.server_end),
        AlertDescription::NO_APPLICATION_PROTOCOL
    );
    assert!(connection.server_events.is_empty());
}

#[test]
fn a_certificate_for_another_name_fails_with_bad_certificate() {
    let mut endpoints = Endpoints::new();
    // The server serves its certificate for example.com to every name.
    endpoints.fallback = true;
    let connection = connect!(&endpoints, Wire::new(), "example.net", unchanged);
    assert_eq!(
        alert_of(connection.client_end),
        AlertDescription::BAD_CERTIFICATE
    );
}

#[test]
fn a_changed_binder_fails_with_decrypt_error() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let second = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                   _,
                                                                   bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client {
            // The binder ends the ClientHello.
            flip_last(bytes, HandshakeType::CLIENT_HELLO);
        }
    });
    let end = second.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::Resumption {
            source: ResumptionError::Binder { .. }
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::DECRYPT_ERROR);
}

#[test]
fn refused_transport_parameters_fail_through_the_connection() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    wire.server.parameters.refuse = true;
    let connection = connect!(&endpoints, wire, "example.com", unchanged);
    match connection.server_end {
        Some(Err(error)) => {
            assert_eq!(error.transport(), Some(&Fault::Parameters));
            assert!(error.alert().is_none());
        }
        _ => panic!("the server did not fail"),
    }
}

#[test]
fn bytes_left_unread_at_a_level_fail_through_the_connection() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client && level == CryptoLevel::Initial {
            // The start of a message after the ClientHello.
            bytes.push(HandshakeType::CLIENT_HELLO.get());
        }
    });
    match connection.server_end {
        Some(Err(error)) => {
            assert_eq!(
                error.transport(),
                Some(&Fault::Unread(CryptoLevel::Initial))
            );
        }
        _ => panic!("the server did not fail"),
    }
}

#[test]
fn bytes_the_client_leaves_unread_at_a_level_fail_through_the_connection() {
    for left in [CryptoLevel::Initial, CryptoLevel::Handshake] {
        let endpoints = Endpoints::new();
        let change = |from, level, bytes: &mut Vec<u8>| {
            if from == Sender::Server && level == left {
                bytes.push(HandshakeType::FINISHED.get());
            }
        };
        let connection = connect!(&endpoints, Wire::new(), "example.com", change);
        let Some(Err(error)) = connection.client_end else {
            panic!("the client did not fail at {left:?}")
        };
        assert_eq!(error.transport(), Some(&Fault::Unread(left)));
    }
}

#[test]
fn a_key_update_after_the_handshake_fails_with_unexpected_message() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::OneRtt {
            // KeyUpdate, which QUIC does not carry (RFC 9001 §6).
            bytes.extend([HandshakeType::KEY_UPDATE.get(), 0, 0, 1, 0]);
        }
    });
    assert!(matches!(connection.server_end, Some(Ok(()))));
    assert_eq!(
        alert_of(connection.client_end),
        AlertDescription::UNEXPECTED_MESSAGE
    );
}

/// The quic_transport_parameters extension of the client: its type and the
/// length of "client parameters".
const CLIENT_PARAMETERS: [u8; 4] = [0x00, 0x39, 0x00, 0x11];

#[test]
fn a_client_hello_without_tls_1_3_fails_with_protocol_version() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client
            && messages(bytes).first().map(|m| m.0) == Some(HandshakeType::CLIENT_HELLO)
        {
            // supported_versions with TLS 1.3 alone becomes TLS 1.2 alone.
            replace(
                bytes,
                &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04],
                &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03],
            );
        }
    });
    let end = connection.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::ClientHelloRequirement {
            source: ClientHelloRequirementError::UnsupportedVersion
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::PROTOCOL_VERSION);
}

/// A client of an earlier version resumes a session by its legacy_session_id,
/// which QUIC forbids to one of TLS 1.3 (RFC 9001 §8.4).
#[test]
fn the_version_is_judged_before_the_session_id() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client
            && messages(bytes).first().map(|m| m.0) == Some(HandshakeType::CLIENT_HELLO)
        {
            replace(
                bytes,
                &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04],
                &[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03],
            );
            assert_eq!(bytes[4 + 2 + 32], 0);
            bytes[4 + 2 + 32] = 1;
            bytes.insert(4 + 2 + 32 + 1, 0x5a);
            let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) + 1;
            bytes[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        }
    });
    let end = connection.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::ClientHelloRequirement {
            source: ClientHelloRequirementError::UnsupportedVersion
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::PROTOCOL_VERSION);
}

/// An extension block of 7 bytes is of the syntax (RFC 9846 §4.2.2), so the
/// ClientHello is judged by what it lacks.
#[test]
fn a_client_hello_of_supported_versions_alone_fails_with_missing_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client
            && messages(bytes).first().map(|m| m.0) == Some(HandshakeType::CLIENT_HELLO)
        {
            let mut hello = vec![1, 0, 0, 50, 0x03, 0x03];
            hello.extend([0x11; 32]);
            // No session ID, one suite, the null compression method, and
            // supported_versions with TLS 1.3 alone.
            hello.extend([0, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
            hello.extend([0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
            *bytes = hello;
        }
    });
    let end = connection.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::ClientHelloRequirement {
            source: ClientHelloRequirementError::MissingSignatureAlgorithms { .. }
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::MISSING_EXTENSION);
}

#[test]
fn a_client_hello_without_transport_parameters_fails_with_missing_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client
            && messages(bytes).first().map(|m| m.0) == Some(HandshakeType::CLIENT_HELLO)
        {
            // The extension becomes one of an unknown type.
            replace(bytes, &CLIENT_PARAMETERS, &[0x7a, 0x7a, 0x00, 0x11]);
        }
    });
    let end = connection.server_end;
    assert!(matches!(
        end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
        Some(ServerAlertError::ClientHelloRequirement {
            source: ClientHelloRequirementError::MissingQuicTransportParameters
        })
    ));
    assert_eq!(alert_of(end), AlertDescription::MISSING_EXTENSION);
}

#[test]
fn a_client_hello_with_a_session_id_is_a_protocol_violation() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       _,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Client
            && messages(bytes).first().map(|m| m.0) == Some(HandshakeType::CLIENT_HELLO)
        {
            // The empty legacy_session_id, after the header, the version
            // and the random, becomes one byte long; the message grows by
            // one byte.
            assert_eq!(bytes[4 + 2 + 32], 0);
            bytes[4 + 2 + 32] = 1;
            bytes.insert(4 + 2 + 32 + 1, 0x5a);
            let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) + 1;
            bytes[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        }
    });
    match connection.server_end {
        Some(Err(error)) => {
            let Some(ProtocolViolationError::LegacySessionId { source }) =
                error.protocol_violation()
            else {
                panic!("not a protocol violation: {error:?}")
            };
            assert_eq!(source.session_id().as_bytes(), [0x5a]);
            assert!(error.alert().is_none() && error.transport().is_none());
        }
        _ => panic!("the server did not fail"),
    }
    assert!(connection.server_events.is_empty());
}

#[test]
fn a_ticket_with_another_early_data_size_is_a_protocol_violation() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::OneRtt {
            // early_data is the last extension of each NewSessionTicket.
            for (found, range) in messages(bytes) {
                if found == HandshakeType::NEW_SESSION_TICKET {
                    assert_eq!(
                        &bytes[range.end - 8..range.end],
                        [0x00, 0x2a, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff]
                    );
                    bytes[range.end - 4..range.end].copy_from_slice(&[0x00, 0x00, 0x40, 0x00]);
                }
            }
        }
    });
    assert!(matches!(connection.server_end, Some(Ok(()))));
    match connection.client_end {
        Some(Err(error)) => {
            let Some(ProtocolViolationError::MaxEarlyDataSize { source }) =
                error.protocol_violation()
            else {
                panic!("not a protocol violation: {error:?}")
            };
            assert_eq!(source.size().get(), 0x4000);
            assert!(error.alert().is_none());
        }
        _ => panic!("the client did not fail"),
    }
    // No ticket was kept: the next connection does a full handshake.
    let again = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let agreed = agreed(&again.server_events, &again.client_events);
    assert!(!agreed.resumed);
}
