use crate::{
    alert::{AlertDescription, CallsForAlert},
    cipher_suite::CipherSuite,
    client::{
        checks::{
            UnsolicitedExtensionError,
            certificate::{
                CheckCertificateRequestError, ServerSignatureError, VerifyServerCertificateError,
            },
            client_hello::ClientHelloError,
            encrypted_extensions::CheckEncryptedExtensionsError,
            new_session_ticket::CheckPostHandshakeMessageError,
            server_hello::{
                CheckReplyError, CheckRetriedServerHelloError, HelloFieldError, RetryRequestError,
                ServerHelloError, key_exchange_alert,
            },
        },
        offering::InvalidOfferError,
    },
    engine::HandshakeError,
    extension::{ExtensionType, pre_shared_key::InvalidOfferedPsksError},
    message::{
        certificate::codec::ReadCertificateError,
        certificate_request::codec::ReadCertificateRequestError,
        client_hello::InvalidClientHelloError, codec::ReadHandshakeMessageError,
        encrypted_extensions::codec::ReadEncryptedExtensionsError,
        new_session_ticket::codec::ReadNewSessionTicketError,
        server_hello::codec::ReadServerHelloMessageError,
    },
    schedule::{CertificateVerifyError, FinishedError, UnofferedPskError},
    vector::LengthOutOfRangeError,
    verify::public_key::SchemeKeyMismatchError,
    version::ProtocolVersion,
};
use nitori_crypto::{
    CompleteError, KeyGenerationFailedError, NamedGroup, RandomError, SignatureScheme,
};
use nitori_io::error::WriteZeroError;
use snafu::Snafu;

/// How a client's handshake fails with an alert.
///
/// `V` is the failure of the certificate verifier.
#[derive(Debug, Snafu)]
#[snafu(module(client_alert_error), visibility(pub(crate)))]
pub enum ClientAlertError<V> {
    /// The offering leaves nothing to offer.
    #[snafu(display("nothing to offer"))]
    Offer {
        /// The failure.
        source: InvalidOfferError,
    },
    /// A key share could not be generated.
    #[snafu(display("key share generation failed"))]
    KeyGeneration {
        /// The failure.
        source: KeyGenerationFailedError,
    },
    /// The backend gave no random bytes.
    #[snafu(display("random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// A list of the offer does not fit the ClientHello.
    #[snafu(display("offered list too long"))]
    OfferList {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The ticket cannot be offered as a PSK identity.
    #[snafu(display("ticket cannot be offered"))]
    TicketIdentity {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The PSK of the ticket does not fit `pre_shared_key`.
    #[snafu(display("pre_shared_key too long"))]
    OfferedPsks {
        /// The failure.
        source: InvalidOfferedPsksError,
    },
    /// The ClientHello does not fit its extension block.
    #[snafu(display("ClientHello invalid"))]
    ClientHello {
        /// The failure.
        source: InvalidClientHelloError,
    },
    /// A handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The ServerHello or HelloRetryRequest could not be read.
    #[snafu(display("ServerHello read failed"))]
    ServerHello {
        /// The failure.
        source: ReadServerHelloMessageError,
    },
    /// A second HelloRetryRequest arrived (RFC 9846 §4.2.4).
    #[snafu(display("second HelloRetryRequest"))]
    SecondRetry,
    /// The server did not select TLS 1.3 in `supported_versions`: it
    /// selected another version, or, without the extension, a version
    /// before TLS 1.3 (RFC 9846 §4.2.3, §4.3.1).
    #[snafu(display("server selected {version:?}, not TLS 1.3"))]
    Version {
        /// The selected version, `None` without the extension.
        version: Option<ProtocolVersion>,
    },
    /// The server echoed another legacy_session_id (RFC 9846 §4.2.3).
    #[snafu(display("legacy_session_id_echo differs from the ClientHello"))]
    SessionIdEcho,
    /// The server selected a cipher suite the client did not offer.
    #[snafu(display("server selected {suite:?}, which was not offered"))]
    UnofferedSuite {
        /// The suite.
        suite: CipherSuite,
    },
    /// The ServerHello selected another cipher suite than the
    /// HelloRetryRequest (RFC 9846 §4.2.4).
    #[snafu(display("ServerHello suite {suite:?} differs from the HelloRetryRequest's"))]
    RetrySuite {
        /// The suite of the ServerHello.
        suite: CipherSuite,
    },
    /// The HelloRetryRequest asked for a group the client did not list, or
    /// one it already shared (RFC 9846 §4.3.8).
    #[snafu(display("HelloRetryRequest asked for {group:?}"))]
    RetryGroup {
        /// The group.
        group: NamedGroup,
    },
    /// The HelloRetryRequest would not change the ClientHello
    /// (RFC 9846 §4.2.4).
    #[snafu(display("HelloRetryRequest changes nothing"))]
    RetryWithoutChange,
    /// The ServerHello has no key share.
    #[snafu(display("ServerHello has no key share"))]
    MissingServerShare,
    /// The server's key share is of a group the client did not share.
    #[snafu(display("server share of {group:?}, which was not shared"))]
    UnsharedGroup {
        /// The group.
        group: NamedGroup,
    },
    /// The key exchange could not be completed.
    #[snafu(display("key exchange failed"))]
    KeyExchange {
        /// The failure.
        source: CompleteError,
    },
    /// The server selected a PSK the client did not offer.
    #[snafu(display("server selected an unoffered PSK"))]
    Psk {
        /// The failure.
        source: UnofferedPskError,
    },
    /// The server selected the PSK with a cipher suite of another hash
    /// (RFC 9846 §4.3.11).
    #[snafu(display("PSK selected with a suite of another hash"))]
    PskHash,
    /// EncryptedExtensions could not be read.
    #[snafu(display("EncryptedExtensions read failed"))]
    EncryptedExtensions {
        /// The failure.
        source: ReadEncryptedExtensionsError,
    },
    /// EncryptedExtensions has no `quic_transport_parameters`
    /// (RFC 9001 §8.2).
    #[snafu(display("EncryptedExtensions lacks transport parameters"))]
    MissingTransportParameters,
    /// The client offered application protocols and the server selected
    /// none (RFC 9001 §8.1).
    #[snafu(display("no application protocol selected"))]
    NoApplicationProtocol,
    /// The server selected a protocol the client did not offer.
    #[snafu(display("server selected an unoffered application protocol"))]
    UnofferedProtocol,
    /// A server message carries an extension the corresponding
    /// ClientHello did not offer (RFC 9846 §4.3).
    #[snafu(display("unsolicited {extension:?}"))]
    Unsolicited {
        /// The extension type that was not offered in the corresponding ClientHello.
        extension: ExtensionType,
    },
    /// The server accepted 0-RTT without accepting the first PSK
    /// (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted without the PSK"))]
    EarlyDataWithoutPsk,
    /// The server accepted 0-RTT with another cipher suite than the
    /// ticket's (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with {suite:?}, which differs from the ticket's"))]
    EarlyDataCipherSuite {
        /// The suite selected in ServerHello.
        suite: CipherSuite,
    },
    /// The server accepted 0-RTT with another application protocol than the
    /// ticket's (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with an application protocol differing from the ticket's"))]
    EarlyDataApplicationProtocol,
    /// The CertificateRequest could not be read.
    #[snafu(display("CertificateRequest read failed"))]
    CertificateRequest {
        /// The failure.
        source: ReadCertificateRequestError,
    },
    /// The CertificateRequest has a certificate_request_context, which only
    /// post-handshake authentication uses (RFC 9846 §4.4.2).
    #[snafu(display("CertificateRequest has a certificate_request_context"))]
    CertificateRequestContext,
    /// The Certificate could not be read.
    #[snafu(display("Certificate read failed"))]
    Certificate {
        /// The failure.
        source: ReadCertificateError,
    },
    /// The server's Certificate has a certificate_request_context, which is
    /// empty in server authentication (RFC 9846 §4.5.1).
    #[snafu(display("server Certificate has a certificate_request_context"))]
    CertificateContext,
    /// The certificate chain does not authenticate the server.
    #[snafu(display("server certificate rejected"))]
    Verify {
        /// The failure.
        source: V,
    },
    /// CertificateVerify uses a scheme the client did not offer.
    #[snafu(display("CertificateVerify uses {scheme:?}, which was not offered"))]
    UnofferedScheme {
        /// The scheme.
        scheme: SignatureScheme,
    },
    /// CertificateVerify uses a scheme that does not fit the certificate's
    /// key.
    #[snafu(display("CertificateVerify scheme does not fit the key"))]
    SchemeKey {
        /// The failure.
        source: SchemeKeyMismatchError,
    },
    /// CertificateVerify does not verify.
    #[snafu(display("CertificateVerify rejected"))]
    CertificateVerify {
        /// The failure.
        source: CertificateVerifyError,
    },
    /// The server's Finished is not valid.
    #[snafu(display("server Finished rejected"))]
    Finished {
        /// The failure.
        source: FinishedError,
    },
    /// A NewSessionTicket could not be read.
    #[snafu(display("NewSessionTicket read failed"))]
    NewSessionTicket {
        /// The failure.
        source: ReadNewSessionTicketError,
    },
    /// The output stopped accepting bytes.
    #[snafu(display("CRYPTO output stopped"))]
    OutputStopped {
        /// The failure.
        source: WriteZeroError,
    },
}

impl<V: CallsForAlert> CallsForAlert for ClientAlertError<V> {
    /// The alert the failure calls for: unexpected_message for a second
    /// HelloRetryRequest; protocol_version when the server selected a
    /// version before TLS 1.3; missing_extension without transport
    /// parameters; no_application_protocol when none was selected;
    /// unsupported_extension for an unsolicited one; illegal_parameter for
    /// the other fields that disagree with the ClientHello and for a
    /// certificate_request_context during the handshake; internal_error for
    /// failures of the client itself; and that of the source otherwise.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ServerHello { source } => source.alert(),
            Self::SecondRetry => CheckRetriedServerHelloError::SecondRetry.alert(),
            &Self::Version { version } => HelloFieldError::Version { version }.alert(),
            Self::SessionIdEcho => HelloFieldError::SessionIdEcho.alert(),
            &Self::UnofferedSuite { suite } => HelloFieldError::UnofferedSuite { suite }.alert(),
            &Self::RetrySuite { suite } => {
                CheckRetriedServerHelloError::RetrySuite { suite }.alert()
            }
            &Self::RetryGroup { group } => RetryRequestError::RetryGroup { group }.alert(),
            Self::RetryWithoutChange => RetryRequestError::RetryWithoutChange.alert(),
            Self::MissingServerShare => ServerHelloError::MissingServerShare.alert(),
            &Self::UnsharedGroup { group } => ServerHelloError::UnsharedGroup { group }.alert(),
            Self::PskHash => ServerHelloError::PskHash.alert(),
            Self::KeyExchange { source } => key_exchange_alert(source),
            Self::Psk { source } => source.alert(),
            Self::EncryptedExtensions { source } => source.alert(),
            Self::MissingTransportParameters => {
                CheckEncryptedExtensionsError::MissingTransportParameters.alert()
            }
            Self::NoApplicationProtocol => {
                CheckEncryptedExtensionsError::NoApplicationProtocol.alert()
            }
            Self::UnofferedProtocol => CheckEncryptedExtensionsError::UnofferedProtocol.alert(),
            Self::EarlyDataWithoutPsk => CheckEncryptedExtensionsError::EarlyDataWithoutPsk.alert(),
            &Self::EarlyDataCipherSuite { suite } => {
                CheckEncryptedExtensionsError::EarlyDataCipherSuite { suite }.alert()
            }
            Self::EarlyDataApplicationProtocol => {
                CheckEncryptedExtensionsError::EarlyDataApplicationProtocol.alert()
            }
            &Self::Unsolicited { extension } => UnsolicitedExtensionError::new(extension).alert(),
            Self::CertificateRequest { source } => source.alert(),
            Self::CertificateRequestContext => {
                CheckCertificateRequestError::CertificateRequestContext.alert()
            }
            Self::Certificate { source } => source.alert(),
            Self::CertificateContext => {
                VerifyServerCertificateError::<V>::CertificateRequestContext.alert()
            }
            Self::Verify { source } => source.alert(),
            &Self::UnofferedScheme { scheme } => {
                ServerSignatureError::UnofferedScheme { scheme }.alert()
            }
            Self::SchemeKey { source } => source.alert(),
            Self::CertificateVerify { source } => source.alert(),
            Self::Finished { source } => source.alert(),
            Self::NewSessionTicket { source } => source.alert(),
            Self::Offer { .. }
            | Self::KeyGeneration { .. }
            | Self::Random { .. }
            | Self::OfferList { .. }
            | Self::TicketIdentity { .. }
            | Self::OfferedPsks { .. }
            | Self::ClientHello { .. }
            | Self::OutputStopped { .. } => AlertDescription::INTERNAL_ERROR,
        }
    }
}

/// Each check's failure as the variant of the same rule.
macro_rules! convert {
    ($from:ty { $($pattern:pat => $value:expr,)* }) => {
        impl<V> From<$from> for ClientAlertError<V> {
            fn from(error: $from) -> Self {
                match error {
                    $($pattern => $value,)*
                }
            }
        }
    };
}

convert!(ClientHelloError {
    ClientHelloError::KeyGeneration { source } => Self::KeyGeneration { source },
    ClientHelloError::Random { source } => Self::Random { source },
    ClientHelloError::OfferList { source } => Self::OfferList { source },
    ClientHelloError::TicketIdentity { source } => Self::TicketIdentity { source },
    ClientHelloError::OfferedPsks { source } => Self::OfferedPsks { source },
    ClientHelloError::ClientHello { source } => Self::ClientHello { source },
});

convert!(UnsolicitedExtensionError {
    error => Self::Unsolicited { extension: error.extension() },
});

convert!(HelloFieldError {
    HelloFieldError::Version { version } => Self::Version { version },
    HelloFieldError::Unsolicited { source } => source.into(),
    HelloFieldError::SessionIdEcho => Self::SessionIdEcho,
    HelloFieldError::UnofferedSuite { suite } => Self::UnofferedSuite { suite },
});

convert!(RetryRequestError {
    RetryRequestError::Field { source } => source.into(),
    RetryRequestError::RetryGroup { group } => Self::RetryGroup { group },
    RetryRequestError::RetryWithoutChange => Self::RetryWithoutChange,
});

convert!(ServerHelloError {
    ServerHelloError::Field { source } => source.into(),
    ServerHelloError::MissingServerShare => Self::MissingServerShare,
    ServerHelloError::UnsharedGroup { group } => Self::UnsharedGroup { group },
    ServerHelloError::KeyExchange { source } => Self::KeyExchange { source },
    ServerHelloError::Psk { source } => Self::Psk { source },
    ServerHelloError::PskHash => Self::PskHash,
});

convert!(CheckReplyError {
    CheckReplyError::Read { source } => Self::ServerHello { source },
    CheckReplyError::ServerHello { source } => source.into(),
    CheckReplyError::HelloRetryRequest { source } => source.into(),
});

convert!(CheckRetriedServerHelloError {
    CheckRetriedServerHelloError::Read { source } => Self::ServerHello { source },
    CheckRetriedServerHelloError::SecondRetry => Self::SecondRetry,
    CheckRetriedServerHelloError::RetrySuite { suite } => Self::RetrySuite { suite },
    CheckRetriedServerHelloError::ServerHello { source } => source.into(),
});

convert!(CheckEncryptedExtensionsError {
    CheckEncryptedExtensionsError::Read { source } => Self::EncryptedExtensions { source },
    CheckEncryptedExtensionsError::Unsolicited { source } => source.into(),
    CheckEncryptedExtensionsError::MissingTransportParameters => Self::MissingTransportParameters,
    CheckEncryptedExtensionsError::NoApplicationProtocol => Self::NoApplicationProtocol,
    CheckEncryptedExtensionsError::UnofferedProtocol => Self::UnofferedProtocol,
    CheckEncryptedExtensionsError::EarlyDataWithoutPsk => Self::EarlyDataWithoutPsk,
    CheckEncryptedExtensionsError::EarlyDataCipherSuite { suite } => {
        Self::EarlyDataCipherSuite { suite }
    },
    CheckEncryptedExtensionsError::EarlyDataApplicationProtocol => {
        Self::EarlyDataApplicationProtocol
    },
});

convert!(CheckCertificateRequestError {
    CheckCertificateRequestError::Read { source } => Self::CertificateRequest { source },
    CheckCertificateRequestError::CertificateRequestContext => Self::CertificateRequestContext,
});

impl<V> From<VerifyServerCertificateError<V>> for ClientAlertError<V> {
    fn from(error: VerifyServerCertificateError<V>) -> Self {
        match error {
            VerifyServerCertificateError::Read { source } => Self::Certificate { source },
            VerifyServerCertificateError::CertificateRequestContext => Self::CertificateContext,
            VerifyServerCertificateError::Unsolicited { source } => source.into(),
            VerifyServerCertificateError::Verify { source } => Self::Verify { source },
        }
    }
}

convert!(ServerSignatureError {
    ServerSignatureError::UnofferedScheme { scheme } => Self::UnofferedScheme { scheme },
    ServerSignatureError::SchemeKey { source } => Self::SchemeKey { source },
    ServerSignatureError::CertificateVerify { source } => Self::CertificateVerify { source },
});

impl<V, E> From<CheckPostHandshakeMessageError> for HandshakeError<ClientAlertError<V>, E> {
    fn from(error: CheckPostHandshakeMessageError) -> Self {
        match error {
            CheckPostHandshakeMessageError::Read { source } => Self::Alert {
                source: ClientAlertError::NewSessionTicket { source },
            },
            CheckPostHandshakeMessageError::Violation { source } => {
                Self::ProtocolViolation { source }
            }
        }
    }
}

#[cfg(test)]
mod check_alert_tests {
    use super::*;
    use nitori_crypto::NamedGroup;

    /// The alert of a check's failure, from the check's own error and from
    /// the handshake's error it converts into.
    fn assert_alert<F>(error: F, own: fn(&F) -> AlertDescription, expected: AlertDescription)
    where
        ClientAlertError<!>: From<F>,
    {
        assert_eq!(own(&error), expected);
        assert_eq!(ClientAlertError::<!>::from(error).alert(), expected);
    }

    /// Every failure a check decides by itself, with the alert it calls for;
    /// the failures that wrap a source have the source's.
    #[test]
    fn each_failure_of_a_check_calls_for_its_alert() {
        use AlertDescription as A;
        let extension = ExtensionType::EARLY_DATA;
        let unsolicited = UnsolicitedExtensionError::new(extension);
        let group = NamedGroup::X25519;
        let suite = CipherSuite::TLS_AES_128_GCM_SHA256;

        assert_alert(unsolicited, |e| e.alert(), A::UNSUPPORTED_EXTENSION);
        for (version, alert) in [
            (None, A::PROTOCOL_VERSION),
            (Some(ProtocolVersion::TLS_1_2), A::ILLEGAL_PARAMETER),
        ] {
            assert_alert(HelloFieldError::Version { version }, |e| e.alert(), alert);
        }
        assert_alert(
            HelloFieldError::Unsolicited {
                source: unsolicited,
            },
            HelloFieldError::alert,
            A::UNSUPPORTED_EXTENSION,
        );
        for error in [
            HelloFieldError::SessionIdEcho,
            HelloFieldError::UnofferedSuite { suite },
        ] {
            assert_alert(error, HelloFieldError::alert, A::ILLEGAL_PARAMETER);
        }
        for error in [
            RetryRequestError::RetryGroup { group },
            RetryRequestError::RetryWithoutChange,
        ] {
            assert_alert(error, RetryRequestError::alert, A::ILLEGAL_PARAMETER);
        }
        for error in [
            ServerHelloError::MissingServerShare,
            ServerHelloError::UnsharedGroup { group },
            ServerHelloError::PskHash,
        ] {
            assert_alert(error, ServerHelloError::alert, A::ILLEGAL_PARAMETER);
        }
        assert_alert(
            CheckRetriedServerHelloError::SecondRetry,
            CheckRetriedServerHelloError::alert,
            A::UNEXPECTED_MESSAGE,
        );
        assert_alert(
            CheckRetriedServerHelloError::RetrySuite { suite },
            CheckRetriedServerHelloError::alert,
            A::ILLEGAL_PARAMETER,
        );
        for (error, alert) in [
            (
                CheckEncryptedExtensionsError::Unsolicited {
                    source: unsolicited,
                },
                A::UNSUPPORTED_EXTENSION,
            ),
            (
                CheckEncryptedExtensionsError::MissingTransportParameters,
                A::MISSING_EXTENSION,
            ),
            (
                CheckEncryptedExtensionsError::NoApplicationProtocol,
                A::NO_APPLICATION_PROTOCOL,
            ),
            (
                CheckEncryptedExtensionsError::UnofferedProtocol,
                A::ILLEGAL_PARAMETER,
            ),
            (
                CheckEncryptedExtensionsError::EarlyDataWithoutPsk,
                A::ILLEGAL_PARAMETER,
            ),
            (
                CheckEncryptedExtensionsError::EarlyDataCipherSuite { suite },
                A::ILLEGAL_PARAMETER,
            ),
            (
                CheckEncryptedExtensionsError::EarlyDataApplicationProtocol,
                A::ILLEGAL_PARAMETER,
            ),
        ] {
            assert_alert(error, CheckEncryptedExtensionsError::alert, alert);
        }
        assert_alert(
            CheckCertificateRequestError::CertificateRequestContext,
            CheckCertificateRequestError::alert,
            A::ILLEGAL_PARAMETER,
        );
        // The verifier's failure is never made here, so `!` stands for it.
        assert_alert(
            VerifyServerCertificateError::<!>::CertificateRequestContext,
            VerifyServerCertificateError::alert,
            A::ILLEGAL_PARAMETER,
        );
        assert_alert(
            VerifyServerCertificateError::<!>::Unsolicited {
                source: unsolicited,
            },
            VerifyServerCertificateError::alert,
            A::UNSUPPORTED_EXTENSION,
        );
        assert_alert(
            ServerSignatureError::UnofferedScheme {
                scheme: SignatureScheme::ED25519,
            },
            ServerSignatureError::alert,
            A::ILLEGAL_PARAMETER,
        );
    }
}
