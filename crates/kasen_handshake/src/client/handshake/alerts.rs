use crate::{
    alert::{AlertDescription, CallsForAlert},
    client::{
        checks::{
            certificate::{
                CheckCertificateRequestError, ServerSignatureError, VerifyServerCertificateError,
            },
            client_hello::ClientHelloError,
            encrypted_extensions::CheckEncryptedExtensionsError,
            new_session_ticket::CheckPostHandshakeMessageError,
            server_hello::{CheckReplyError, CheckRetriedServerHelloError},
        },
        offering::InvalidOfferError,
    },
    handshake::HandshakeError,
    message::{
        codec::ReadHandshakeMessageError, new_session_ticket::codec::ReadNewSessionTicketError,
    },
    schedule::FinishedError,
};
use nitori_io::error::WriteZeroError;
use snafu::Snafu;

/// How a client's handshake fails with an alert.
///
/// Each of the [checks](crate::client::checks) has a failure of its own,
/// which is the source here. `V` is the failure of the certificate verifier.
#[derive(Debug, Snafu)]
#[snafu(module(client_alert_error), visibility(pub(crate)))]
pub enum ClientAlertError<V> {
    /// The offering leaves nothing to offer.
    #[snafu(display("nothing to offer"))]
    Offer {
        /// The failure.
        source: InvalidOfferError,
    },
    /// A ClientHello could not be made.
    #[snafu(context(false), display("ClientHello could not be made"))]
    ClientHello {
        /// The failure.
        source: ClientHelloError,
    },
    /// A handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The reply to the first ClientHello may not be used.
    #[snafu(context(false), display("server's reply rejected"))]
    Reply {
        /// The failure.
        source: CheckReplyError,
    },
    /// The reply to the second ClientHello may not be used.
    #[snafu(
        context(false),
        display("server's reply to the second ClientHello rejected")
    )]
    RetriedReply {
        /// The failure.
        source: CheckRetriedServerHelloError,
    },
    /// EncryptedExtensions may not be used.
    #[snafu(context(false), display("EncryptedExtensions rejected"))]
    EncryptedExtensions {
        /// The failure.
        source: CheckEncryptedExtensionsError,
    },
    /// The CertificateRequest may not be answered.
    #[snafu(context(false), display("CertificateRequest rejected"))]
    CertificateRequest {
        /// The failure.
        source: CheckCertificateRequestError,
    },
    /// The server's Certificate does not authenticate it.
    #[snafu(context(false), display("server Certificate rejected"))]
    Certificate {
        /// The failure.
        source: VerifyServerCertificateError<V>,
    },
    /// The server's CertificateVerify does not authenticate it.
    #[snafu(context(false), display("server CertificateVerify rejected"))]
    CertificateVerify {
        /// The failure.
        source: ServerSignatureError,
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
    /// The alert the failure calls for: internal_error for an offer that
    /// cannot be made and an output that stopped, and that of the source
    /// otherwise.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::ClientHello { source } => source.alert(),
            Self::Message { source } => source.alert(),
            Self::Reply { source } => source.alert(),
            Self::RetriedReply { source } => source.alert(),
            Self::EncryptedExtensions { source } => source.alert(),
            Self::CertificateRequest { source } => source.alert(),
            Self::Certificate { source } => source.alert(),
            Self::CertificateVerify { source } => source.alert(),
            Self::Finished { source } => source.alert(),
            Self::NewSessionTicket { source } => source.alert(),
            Self::Offer { .. } | Self::OutputStopped { .. } => AlertDescription::INTERNAL_ERROR,
        }
    }
}

impl<V, E> From<CheckPostHandshakeMessageError> for HandshakeError<ClientAlertError<V>, E> {
    /// A protocol violation for a broken rule of QUIC, an alert otherwise.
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
