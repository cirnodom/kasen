use super::ReadFirstClientHelloError;
use crate::{
    alert::{AlertDescription, CallsForAlert},
    engine::HandshakeError,
    extension::{InvalidExtensionBlockError, pre_shared_key::PskIndex},
    message::{
        certificate::{InvalidCertificateEntryError, InvalidCertificateError},
        client_hello::codec::ReadClientHelloError,
        codec::ReadHandshakeMessageError,
    },
    schedule::{BinderMismatchError, FinishedError},
    server::{
        choice::NoCommonParametersError,
        hello::{ClientHelloError, MissingSignatureAlgorithmsError},
        identity::NoCommonSchemeError,
        resumption::ResumptionError,
        selection::{ProtocolNotOfferedError, RetryError, SelectionError},
    },
    vector::LengthOutOfRangeError,
};
use nitori_crypto::{RandomError, ServerShareError};
use nitori_io::error::WriteZeroError;
use snafu::Snafu;

/// A required extension a ClientHello lacks (RFC 9846 §9.2, RFC 9001
/// §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequiredExtension {
    /// `supported_groups`: the server uses (EC)DHE in every handshake.
    SupportedGroups,
    /// `key_share`, which goes with `supported_groups`.
    KeyShare,
    /// `signature_algorithms`, for a server that authenticates with a
    /// certificate.
    SignatureAlgorithms,
    /// `psk_key_exchange_modes`, which goes with `pre_shared_key`.
    PskKeyExchangeModes,
    /// `quic_transport_parameters`.
    QuicTransportParameters,
}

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
    /// The ClientHello does not offer TLS 1.3 in `supported_versions`.
    #[snafu(display("ClientHello does not offer TLS 1.3"))]
    UnsupportedVersion,
    /// The ClientHello lacks a required extension.
    #[snafu(display("ClientHello lacks {extension:?}"))]
    MissingExtension {
        /// The extension.
        extension: RequiredExtension,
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
    /// The ClientHello and the server have no suite or no group in common.
    #[snafu(display("no common parameters"))]
    NoCommonParameters {
        /// Which.
        source: NoCommonParametersError,
    },
    /// The parameter choice picked a suite or group the client did not
    /// offer.
    #[snafu(display("parameter choice outside the client's offer"))]
    ChoiceNotOffered,
    /// The target selection picked an application protocol the client did
    /// not offer, in the first ClientHello or in the second (RFC 7301 §3.2).
    #[snafu(display("application protocol outside the client's offer"))]
    ProtocolNotOffered,
    /// The second ClientHello does not carry exactly one key share, of the
    /// group the HelloRetryRequest named (RFC 9846 §4.2.2).
    #[snafu(display("second ClientHello does not share the requested group"))]
    RetryKeyShare,
    /// The second ClientHello no longer offers the suite or the group the
    /// HelloRetryRequest named.
    #[snafu(display("second ClientHello withdrew the chosen suite or group"))]
    RetryOffer,
    /// The ticket policy named an identity the ClientHello does not have.
    #[snafu(display("ticket policy named PSK {}, which was not offered", index.get()))]
    TicketIndex {
        /// The index.
        index: PskIndex,
    },
    /// The binder of the PSK does not match.
    #[snafu(display("PSK binder rejected"))]
    Binder {
        /// The failure.
        source: BinderMismatchError,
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
    /// The alert the failure calls for: protocol_version without TLS 1.3
    /// (RFC 9846 §4.3.1), missing_extension for a required extension
    /// (§9.2), illegal_parameter for a second ClientHello that does not
    /// follow the HelloRetryRequest (§4.1.2) and an invalid key share,
    /// decrypt_error for a binder (§4.2.11), handshake_failure without
    /// common parameters or scheme, internal_error for failures of the
    /// server itself, and that of the source otherwise.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ClientHello { source } => source.alert(),
            Self::UnsupportedVersion => AlertDescription::PROTOCOL_VERSION,
            Self::MissingExtension { .. } => AlertDescription::MISSING_EXTENSION,
            Self::Layers { source } => source.alert(),
            Self::Target { source } => source.alert(),
            Self::NoCommonParameters { source } => source.alert(),
            Self::RetryKeyShare | Self::RetryOffer => AlertDescription::ILLEGAL_PARAMETER,
            Self::Binder { source } => source.alert(),
            Self::KeyExchange { source } => match source {
                ServerShareError::InvalidPeerShare { .. } => AlertDescription::ILLEGAL_PARAMETER,
                ServerShareError::KeyGeneration { .. } => AlertDescription::INTERNAL_ERROR,
            },
            Self::NoCommonScheme { source } => source.alert(),
            Self::Finished { source } => source.alert(),
            Self::ChoiceNotOffered
            | Self::ProtocolNotOffered
            | Self::TicketIndex { .. }
            | Self::Random { .. }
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

impl<L, S, G> From<MissingSignatureAlgorithmsError> for ServerAlertError<L, S, G> {
    fn from(_: MissingSignatureAlgorithmsError) -> Self {
        Self::MissingExtension {
            extension: RequiredExtension::SignatureAlgorithms,
        }
    }
}

fn missing<L, S, G>(extension: RequiredExtension) -> ServerAlertError<L, S, G> {
    ServerAlertError::MissingExtension { extension }
}

impl<L, S, G, E> From<ClientHelloError> for HandshakeError<ServerAlertError<L, S, G>, E> {
    /// A protocol violation for a legacy_session_id, an alert otherwise.
    fn from(error: ClientHelloError) -> Self {
        let source = match error {
            ClientHelloError::LegacySessionId { source } => {
                return Self::ProtocolViolation {
                    source: source.into(),
                };
            }
            ClientHelloError::UnsupportedVersion => ServerAlertError::UnsupportedVersion,
            ClientHelloError::MissingSupportedGroups => missing(RequiredExtension::SupportedGroups),
            ClientHelloError::MissingKeyShare => missing(RequiredExtension::KeyShare),
            ClientHelloError::MissingPskKeyExchangeModes => {
                missing(RequiredExtension::PskKeyExchangeModes)
            }
            ClientHelloError::MissingQuicTransportParameters => {
                missing(RequiredExtension::QuicTransportParameters)
            }
        };
        Self::Alert { source }
    }
}

impl<L, S, G> From<ProtocolNotOfferedError> for ServerAlertError<L, S, G> {
    fn from(_: ProtocolNotOfferedError) -> Self {
        Self::ProtocolNotOffered
    }
}

impl<L, S, G> From<SelectionError> for ServerAlertError<L, S, G> {
    fn from(error: SelectionError) -> Self {
        match error {
            SelectionError::NoCommonParameters { source } => Self::NoCommonParameters { source },
            SelectionError::SuiteNotOffered | SelectionError::GroupNotOffered => {
                Self::ChoiceNotOffered
            }
            SelectionError::ProtocolNotOffered { source } => source.into(),
        }
    }
}

impl<L, S, G> From<RetryError> for ServerAlertError<L, S, G> {
    fn from(error: RetryError) -> Self {
        match error {
            RetryError::SuiteWithdrawn | RetryError::GroupWithdrawn => Self::RetryOffer,
            RetryError::KeyShare => Self::RetryKeyShare,
            RetryError::ProtocolNotOffered { source } => source.into(),
        }
    }
}

impl<L, S, G> From<ResumptionError> for ServerAlertError<L, S, G> {
    fn from(error: ResumptionError) -> Self {
        match error {
            ResumptionError::TicketIndex { index } => Self::TicketIndex { index },
            ResumptionError::Binder { source } => Self::Binder { source },
        }
    }
}
