use crate::{
    alert::{AlertDescription, CallsForAlert},
    extension::InvalidExtensionBlockError,
    handshake::HandshakeError,
    message::{
        certificate::{InvalidCertificateEntryError, InvalidCertificateError},
        client_hello::codec::ReadClientHelloError,
        codec::ReadHandshakeMessageError,
    },
    schedule::FinishedError,
    server::{
        hello::{
            ClientHelloError, ClientHelloRequirementError, MissingSignatureAlgorithmsError,
            ReadFirstClientHelloError,
        },
        identity::NoCommonSchemeError,
        resumption::ResumptionError,
        selection::{RetryError, SelectionError},
    },
    vector::LengthOutOfRangeError,
};
use nitori_crypto::{RandomError, ServerShareError};
use nitori_io::error::WriteZeroError;
use snafu::Snafu;

/// How a server's handshake fails with an alert.
///
/// `L`, `S` and `G` are the failures of opening the layers, selecting the
/// target and signing.
#[derive(Debug, Snafu)]
#[snafu(module(server_alert_error), visibility(pub(crate)))]
pub enum ServerAlertError<L, S, G> {
    /// A handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The ClientHello could not be read.
    #[snafu(display("ClientHello read failed"))]
    ClientHello {
        /// The failure.
        source: ReadClientHelloError,
    },
    /// The ClientHello does not offer what the server requires.
    #[snafu(display("ClientHello not acceptable"))]
    ClientHelloRequirement {
        /// What it lacks.
        source: ClientHelloRequirementError,
    },
    /// The layers of the ClientHello could not be opened.
    #[snafu(display("ClientHello layers could not be opened"))]
    Layers {
        /// The failure.
        source: L,
    },
    /// No target could be selected.
    #[snafu(display("target selection failed"))]
    Target {
        /// The failure.
        source: S,
    },
    /// The parameters of the handshake could not be selected.
    #[snafu(context(false), display("parameter selection failed"))]
    Selection {
        /// The failure.
        source: SelectionError,
    },
    /// The second ClientHello does not follow the HelloRetryRequest.
    #[snafu(
        context(false),
        display("second ClientHello does not follow the HelloRetryRequest")
    )]
    Retry {
        /// The failure.
        source: RetryError,
    },
    /// The offered ticket could not be checked.
    #[snafu(context(false), display("resumption failed"))]
    Resumption {
        /// The failure.
        source: ResumptionError,
    },
    /// The key exchange failed.
    #[snafu(display("key exchange failed"))]
    KeyExchange {
        /// The failure.
        source: ServerShareError,
    },
    /// The backend gave no random bytes.
    #[snafu(display("random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// EncryptedExtensions does not fit its block.
    #[snafu(display("EncryptedExtensions too long"))]
    EncryptedExtensions {
        /// The failure.
        source: InvalidExtensionBlockError,
    },
    /// The server authenticates with a certificate, and the ClientHello, which
    /// offers a PSK, has no `signature_algorithms`.
    #[snafu(context(false), display("no signature schemes for the certificate"))]
    SignatureAlgorithms {
        /// The failure.
        source: MissingSignatureAlgorithmsError,
    },
    /// The key signs with none of the client's schemes.
    #[snafu(display("no common signature scheme"))]
    NoCommonScheme {
        /// The failure.
        source: NoCommonSchemeError,
    },
    /// A certificate of the chain cannot be sent.
    #[snafu(display("certificate of the chain cannot be sent"))]
    CertificateEntry {
        /// The failure.
        source: InvalidCertificateEntryError,
    },
    /// The chain does not fit a Certificate message.
    #[snafu(display("certificate chain too long"))]
    Certificate {
        /// The failure.
        source: InvalidCertificateError,
    },
    /// The signature of CertificateVerify could not be made.
    #[snafu(display("CertificateVerify signing failed"))]
    Signing {
        /// The failure.
        source: G,
    },
    /// The signature does not fit CertificateVerify.
    #[snafu(display("signature length out of range"))]
    SignatureLength {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The client's Finished is not valid.
    #[snafu(display("client Finished rejected"))]
    Finished {
        /// The failure.
        source: FinishedError,
    },
    /// The output stopped accepting bytes.
    #[snafu(display("CRYPTO output stopped"))]
    OutputStopped {
        /// The failure.
        source: WriteZeroError,
    },
}

impl<L: CallsForAlert, S: CallsForAlert, G> CallsForAlert for ServerAlertError<L, S, G> {
    /// The alert the failure calls for: that of the source, where it names
    /// one; illegal_parameter for an invalid key share; and internal_error
    /// for failures of the server itself.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ClientHello { source } => source.alert(),
            Self::ClientHelloRequirement { source } => source.alert(),
            Self::Layers { source } => source.alert(),
            Self::Target { source } => source.alert(),
            Self::Selection { source } => source.alert(),
            Self::Retry { source } => source.alert(),
            Self::Resumption { source } => source.alert(),
            Self::KeyExchange { source } => match source {
                ServerShareError::InvalidPeerShare { .. } => AlertDescription::ILLEGAL_PARAMETER,
                ServerShareError::KeyGeneration { .. } => AlertDescription::INTERNAL_ERROR,
            },
            Self::SignatureAlgorithms { source } => source.alert(),
            Self::NoCommonScheme { source } => source.alert(),
            Self::Finished { source } => source.alert(),
            Self::Random { .. }
            | Self::EncryptedExtensions { .. }
            | Self::CertificateEntry { .. }
            | Self::Certificate { .. }
            | Self::Signing { .. }
            | Self::SignatureLength { .. }
            | Self::OutputStopped { .. } => AlertDescription::INTERNAL_ERROR,
        }
    }
}

impl<L, S, G> From<ReadFirstClientHelloError> for ServerAlertError<L, S, G> {
    fn from(error: ReadFirstClientHelloError) -> Self {
        match error {
            ReadFirstClientHelloError::Message { source } => Self::Message { source },
            ReadFirstClientHelloError::ClientHello { source } => Self::ClientHello { source },
        }
    }
}

impl<L, S, G, E> From<ClientHelloError> for HandshakeError<ServerAlertError<L, S, G>, E> {
    /// A protocol violation for a legacy_session_id, an alert otherwise.
    fn from(error: ClientHelloError) -> Self {
        match error {
            ClientHelloError::LegacySessionId { source } => Self::ProtocolViolation {
                source: source.into(),
            },
            ClientHelloError::Requirement { source } => Self::Alert {
                source: ServerAlertError::ClientHelloRequirement { source },
            },
        }
    }
}
