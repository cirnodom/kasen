//! The client's handshake engine.
//!
//! [`ClientHandshake`] is the start state of a TLS 1.3 handshake for a QUIC
//! client connecting to a [`ServerTarget`], and implements
//! [`ClientHandshakeSteps`]. Like the server's engine, it owns the backend
//! and the client's capabilities, and each step receives the connection as
//! one access, lent on every poll, whose family has the
//! [`ClientHandshakeCapability`] (see [`engine`](crate::engine)): the
//! CRYPTO streams and a [`ClientTransport`], which gives the client's
//! transport parameters and checks the server's.
//!
//! The steps go:
//!
//! 1. [`write_client_hello`](ClientHandshakeSteps::write_client_hello)
//!    takes what to offer from the [`Offering`] and a ticket from the
//!    [`ClientTicketStore`], and writes the ClientHello at Initial, with the
//!    binder of the ticket; the hello names psk_dhe_ke with or without a
//!    ticket, for the server to send tickets. When it offers 0-RTT, it
//!    returns [`EarlyDataOffered`].
//! 2. [`read_server_hello`](ClientHandshakeSteps::read_server_hello) reads
//!    one message at Initial: either a HelloRetryRequest, returning
//!    [`ServerHelloReadOutcome::HelloRetryRequest`] with
//!    [`HelloRetryRequestRead`], or the ServerHello, returning
//!    [`ServerHelloReadOutcome::ServerHello`] with [`ServerHelloRead`].
//! 3. [`write_retry_client_hello`](ClientHandshakeSteps::write_retry_client_hello)
//!    follows a HelloRetryRequest: it generates a new key share if asked,
//!    writes the second ClientHello without `early_data` (RFC 9846 §4.3.10),
//!    and binds any matching ticket over the transcript containing the
//!    HelloRetryRequest.
//! 4. [`read_retried_server_hello`](ClientHandshakeSteps::read_retried_server_hello)
//!    reads the ServerHello after the second ClientHello, rejecting a second
//!    HelloRetryRequest or a changed cipher suite, and returns
//!    [`ServerHelloRead`].
//! 5. [`read_encrypted_extensions`](ClientHandshakeSteps::read_encrypted_extensions)
//!    moves both streams to Handshake, reads EncryptedExtensions, checks the
//!    application protocol and 0-RTT outcome, hands the server's transport
//!    parameters to the connection, and returns [`EncryptedExtensionsRead`].
//! 6. [`read_server_finished`](ClientHandshakeSteps::read_server_finished)
//!    authenticates the server: with its certificate, verified by the
//!    [`CertificateVerifier`], and CertificateVerify, whose scheme must fit
//!    the certificate's key; or with the PSK the server accepted, keeping
//!    the identity the ticket recorded. It verifies the server's Finished
//!    and returns [`ServerFinishedRead`].
//! 7. [`write_client_finished`](ClientHandshakeSteps::write_client_finished)
//!    writes an empty Certificate when the server asked for one (currently only
//!    [`ClientCertificateSelection<Presented = !>`], such as
//!    [`NoClientCertificate`](crate::client::identity::NoClientCertificate), is
//!    supported, so no client CertificateVerify is sent) and writes its own
//!    Finished.
//! 8. [`read_tickets`](ClientHandshakeSteps::read_tickets) moves both
//!    streams to 1-RTT and keeps the tickets of the NewSessionTicket
//!    messages the server sends, for as long as it runs; a ticket that
//!    allows 0-RTT with a max_early_data_size other than 0xffffffff ends it
//!    with [`HandshakeError::ProtocolViolation`] (RFC 9001 §4.6.1), and so
//!    does a CertificateRequest (§4.4).
//!
//! A failure ends the handshake with a [`HandshakeError`].
//!
//! Each step is also a `nitori_call` operation for every
//! [`ClientHandshakeSteps`], through [`write_client_hello_step`],
//! [`read_server_hello_step`], [`write_retry_client_hello_step`],
//! [`read_retried_server_hello_step`], [`read_encrypted_extensions_step`],
//! [`read_server_finished_step`], [`write_client_finished_step`] and
//! [`read_tickets_step`]: `#[call]` generates their operation structs
//! ([`WriteClientHelloStep`] and so on), each with a `new` constructor
//! taking the state, and their extension traits. `#[capability]` generates
//! `ClientTransportExt` and `ClientTransportViewExt`.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use crate::{
    alert::CallsForAlert,
    cipher_suite::CipherSuite,
    client::ticket::StoredTicket,
    crypto::TlsCrypto,
    engine::{CryptoInput, CryptoOutput, HandshakeError, ResumptionScope},
    extension::{OpaqueData, alpn::ProtocolName},
    message::{MessageLimits, new_session_ticket::NewSessionTicket},
    role::Client,
    schedule::{
        Exporter, HandshakeTrafficSecrets, OneRttTrafficSecrets, ResumptionPsk, ResumptionSecret,
        ZeroRttSendTrafficSecret,
    },
    verify::SubjectPublicKey,
};
use bytes::Bytes;
use core::pin::Pin;
use nitori_call::{LentAccess, ReceiverFamily, call, capability};
use nitori_crypto::{AeadAlgorithm, NamedGroup, Secret};
use nitori_io::{Read, Write};

#[cfg(doc)]
use crate::{
    client::{
        ServerTarget, identity::ClientCertificateSelection, offering::Offering,
        ticket::ClientTicketStore,
    },
    verify::CertificateVerifier,
};

mod alerts;
mod handshake;
#[cfg(test)]
mod tests;

pub use alerts::ClientAlertError;
pub use handshake::{
    ClientHandshake, ClientHandshakeCompletedState, ClientHelloWrittenState,
    EncryptedExtensionsReadState, HelloRetryRequestReadState, RetriedClientHelloWrittenState,
    ServerFinishedReadState, ServerHelloReadState,
};

/// The connection's side of the transport parameters, as a client's
/// handshake asks for it.
#[capability]
pub trait ClientTransport: ReceiverFamily {
    /// A failure, such as TRANSPORT_PARAMETER_ERROR.
    type Error;

    /// The client's own transport parameters, for the ClientHello.
    fn local<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v;

    /// Returns the [`ResumptionScope`] used to look up stored tickets for
    /// this connection when building the ClientHello.
    fn resumption_scope<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> ResumptionScope
    where
        Self: 'v;

    /// Checks `peer`, the server's `quic_transport_parameters`, against
    /// what the connection sent and received, such as the connection IDs
    /// (RFC 9000 §7.3), records them, and returns the [`ResumptionScope`]
    /// under which newly received tickets should be stored.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn peer<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
    ) -> Result<ResumptionScope, Self::Error>
    where
        Self: 'v;
}

/// The fixed choices of a client's handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHandshakeSettings {
    /// The limits on the messages the client receives.
    pub limits: MessageLimits,
    /// Whether to offer 0-RTT when the ticket allows it.
    pub early_data: bool,
}

impl Default for ClientHandshakeSettings {
    fn default() -> Self {
        Self {
            limits: MessageLimits::default(),
            early_data: true,
        }
    }
}

/// Who the server is, as the client knows it once the handshake completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerIdentity {
    /// The server authenticated in this handshake with the certificate of
    /// this key, verified for the target.
    Verified(SubjectPublicKey),
    /// The server authenticated with the PSK of a ticket; the identity is
    /// the one the connection of the ticket verified.
    Resumed(SubjectPublicKey),
}

/// What became of the 0-RTT a client offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlyDataOutcome {
    /// The client did not offer 0-RTT.
    NotOffered,
    /// The server accepted it.
    Accepted,
    /// The server rejected it: the connection resets what it sent in 0-RTT
    /// (RFC 9001 §4.6.2).
    Rejected,
}

/// Everything a client's handshake asks of the connection, on one family:
/// the CRYPTO bytes it reads and writes, the moves of their levels, and the
/// transport parameters.
///
/// It is implemented for every family with [`CryptoInput`],
/// [`CryptoOutput`] and [`ClientTransport`] whose failures to read, to move
/// the input's level and to write convert into the error of
/// [`ClientTransport`]; the three conversions are its methods.
pub trait ClientHandshakeCapability: CryptoInput + CryptoOutput + ClientTransport {
    /// Converts a failure to read CRYPTO bytes.
    fn convert_read_error(error: <Self as Read>::Error) -> <Self as ClientTransport>::Error;

    /// Converts a failure to move the input to a level.
    fn convert_level_error(
        error: <Self as CryptoInput>::LevelError,
    ) -> <Self as ClientTransport>::Error;

    /// Converts a failure to write CRYPTO bytes.
    fn convert_write_error(error: <Self as Write<()>>::Error) -> <Self as ClientTransport>::Error;
}

impl<W> ClientHandshakeCapability for W
where
    W: CryptoInput + CryptoOutput + ClientTransport,
    <W as Read>::Error: Into<<W as ClientTransport>::Error>,
    <W as CryptoInput>::LevelError: Into<<W as ClientTransport>::Error>,
    <W as Write<()>>::Error: Into<<W as ClientTransport>::Error>,
{
    fn convert_read_error(error: <W as Read>::Error) -> <W as ClientTransport>::Error {
        error.into()
    }

    fn convert_level_error(error: <W as CryptoInput>::LevelError) -> <W as ClientTransport>::Error {
        error.into()
    }

    fn convert_write_error(error: <W as Write<()>>::Error) -> <W as ClientTransport>::Error {
        error.into()
    }
}

/// The steps of a client's handshake, implemented by the engine's start
/// state.
///
/// As for the server's
/// [`ServerHandshakeSteps`](crate::server::engine::ServerHandshakeSteps):
/// each step takes the state the step before returned by value, with the
/// connection as an access whose family `W` has the
/// [`ClientHandshakeCapability`], and returns what the connection installs
/// with the state of the next step. Every step fails with the same
/// [`HandshakeError`].
///
/// The steps are async functions of the trait, so code generic over the
/// trait cannot name their futures, nor require that they be `Send`.
#[allow(async_fn_in_trait)]
pub trait ClientHandshakeSteps: Sized {
    /// The backend, which the exporter keeps.
    type Crypto: TlsCrypto;

    /// The client's failure, which names its alert.
    type AlertError: CallsForAlert;

    /// The state after the first ClientHello is written.
    type ClientHelloWrittenState;

    /// The state after a HelloRetryRequest is read.
    type HelloRetryRequestReadState;

    /// The state after the second ClientHello is written following a
    /// HelloRetryRequest.
    type RetriedClientHelloWrittenState;

    /// The state after the ServerHello is read.
    type ServerHelloReadState;

    /// The state after EncryptedExtensions is read.
    type EncryptedExtensionsReadState;

    /// The state after the server's Finished is verified.
    type ServerFinishedReadState;

    /// The state after the client's Finished is written.
    type ClientHandshakeCompletedState;

    /// Writes the first ClientHello; returns what 0-RTT needs when it
    /// offers 0-RTT.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_client_hello<W: ClientHandshakeCapability>(
        self,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(Option<EarlyDataOffered>, Self::ClientHelloWrittenState), StepError<Self, W>>;

    /// Reads the ServerHello or HelloRetryRequest at Initial.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn read_server_hello<W: ClientHandshakeCapability>(
        state: Self::ClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloReadOutcome<Self::HelloRetryRequestReadState, Self::ServerHelloReadState>,
        StepError<Self, W>,
    >;

    /// Writes the second ClientHello in response to a HelloRetryRequest.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_retry_client_hello<W: ClientHandshakeCapability>(
        state: Self::HelloRetryRequestReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloWrittenState, StepError<Self, W>>;

    /// Reads the ServerHello sent in response to the second ClientHello.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_retried_server_hello<W: ClientHandshakeCapability>(
        state: Self::RetriedClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloRead, Self::ServerHelloReadState), StepError<Self, W>>;

    /// Moves both streams to Handshake, reads EncryptedExtensions, checks the
    /// application protocol and 0-RTT outcome, and passes the server's
    /// transport parameters to the connection.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_encrypted_extensions<W: ClientHandshakeCapability>(
        state: Self::ServerHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(EncryptedExtensionsRead, Self::EncryptedExtensionsReadState), StepError<Self, W>>;

    /// Authenticates the server and verifies its Finished message, yielding
    /// the 1-RTT traffic secrets, exporter and server identity.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn read_server_finished<W: ClientHandshakeCapability>(
        state: Self::EncryptedExtensionsReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (
            ServerFinishedRead<Self::Crypto>,
            Self::ServerFinishedReadState,
        ),
        StepError<Self, W>,
    >;

    /// Writes an empty Certificate if requested and the client's Finished.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_client_finished<W: ClientHandshakeCapability>(
        state: Self::ServerFinishedReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::ClientHandshakeCompletedState, StepError<Self, W>>;

    /// Moves both streams to 1-RTT and keeps the tickets the server sends;
    /// it ends only when it fails.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_tickets<W: ClientHandshakeCapability>(
        state: Self::ClientHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<!, StepError<Self, W>>;
}

/// How a step of `E` fails on the family `W`.
type StepError<E, W> =
    HandshakeError<<E as ClientHandshakeSteps>::AlertError, <W as ClientTransport>::Error>;

/// What [`ClientHandshakeSteps::write_client_hello`] returns when the
/// ClientHello offers 0-RTT: the secret to send 0-RTT with, and what the
/// ticket remembers of the server.
#[doc(alias = "ZeroRttSendTrafficSecret")]
pub struct EarlyDataOffered {
    /// The AEAD of the ticket's cipher suite.
    pub aead: AeadAlgorithm,
    /// The 0-RTT secret.
    pub secret: ZeroRttSendTrafficSecret,
    /// The server's transport parameters of the ticket's connection, which
    /// 0-RTT keeps to (RFC 9000 §7.4.1).
    pub transport_parameters: Bytes,
    /// The application protocol of the ticket's connection.
    pub application_protocol: Option<ProtocolName<Bytes>>,
}

/// What [`ClientHandshakeSteps::read_server_hello`] returns when the
/// server sends a HelloRetryRequest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloRetryRequestRead {
    /// The cipher suite the server selected.
    pub cipher_suite: CipherSuite,
    /// The key exchange group the server asked for, if any.
    pub key_share_group: Option<NamedGroup>,
    /// Whether the HelloRetryRequest carried a cookie.
    pub has_cookie: bool,
}

/// What [`ClientHandshakeSteps::read_server_hello`] read: either a
/// HelloRetryRequest (which rejects any offered 0-RTT, RFC 9001 §4.6.2,
/// §5.6) or the ServerHello itself.
pub enum ServerHelloReadOutcome<R, S> {
    /// The server sent a HelloRetryRequest.
    HelloRetryRequest(HelloRetryRequestRead, R),
    /// The server sent a ServerHello with Handshake traffic secrets.
    ServerHello(ServerHelloRead, S),
}

/// What [`ClientHandshakeSteps::read_server_hello`] or
/// [`ClientHandshakeSteps::read_retried_server_hello`] returns: the Handshake
/// traffic secrets.
#[doc(alias = "HandshakeTrafficSecrets")]
pub struct ServerHelloRead {
    /// The AEAD of the cipher suite, for every later secret.
    pub aead: AeadAlgorithm,
    /// The Handshake traffic secrets.
    pub secrets: HandshakeTrafficSecrets,
}

/// What [`ClientHandshakeSteps::read_encrypted_extensions`] returns:
/// the negotiated application protocol and the 0-RTT outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedExtensionsRead {
    /// The application protocol the server selected, if any.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// Whether offered 0-RTT was accepted or rejected (RFC 9001 §4.6.2, §5.6).
    pub early_data: EarlyDataOutcome,
}

/// What [`ClientHandshakeSteps::read_server_finished`] returns: the
/// 1-RTT traffic secrets, exporter and authenticated server identity.
pub struct ServerFinishedRead<C: TlsCrypto> {
    /// The 1-RTT traffic secrets.
    pub secrets: OneRttTrafficSecrets,
    /// The connection's exporter.
    pub exporter: Exporter<C>,
    /// How the server authenticated and its public key.
    pub identity: ServerIdentity,
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_client_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_client_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
) -> Result<
    (
        Option<EarlyDataOffered>,
        <E as ClientHandshakeSteps>::ClientHelloWrittenState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    tls.write_client_hello(host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ClientHelloWrittenState,
) -> Result<
    ServerHelloReadOutcome<
        <E as ClientHandshakeSteps>::HelloRetryRequestReadState,
        <E as ClientHandshakeSteps>::ServerHelloReadState,
    >,
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_server_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_retry_client_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn write_retry_client_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::HelloRetryRequestReadState,
) -> Result<<E as ClientHandshakeSteps>::RetriedClientHelloWrittenState, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::write_retry_client_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_retried_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_retried_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::RetriedClientHelloWrittenState,
) -> Result<
    (
        ServerHelloRead,
        <E as ClientHandshakeSteps>::ServerHelloReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_retried_server_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_encrypted_extensions`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_encrypted_extensions_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ServerHelloReadState,
) -> Result<
    (
        EncryptedExtensionsRead,
        <E as ClientHandshakeSteps>::EncryptedExtensionsReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_encrypted_extensions(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_server_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_server_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::EncryptedExtensionsReadState,
) -> Result<
    (
        ServerFinishedRead<<E as ClientHandshakeSteps>::Crypto>,
        <E as ClientHandshakeSteps>::ServerFinishedReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_server_finished(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_client_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn write_client_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ServerFinishedReadState,
) -> Result<<E as ClientHandshakeSteps>::ClientHandshakeCompletedState, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::write_client_finished(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_tickets`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn read_tickets_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ClientHandshakeCompletedState,
) -> Result<!, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_tickets(state, host).await
}

/// Builds a [`StoredTicket`] from the received ticket and connection state,
/// copying byte slices out of the received message buffers.
#[allow(clippy::too_many_arguments)]
fn stored_ticket<B: TlsCrypto>(
    received: &NewSessionTicket<Bytes>,
    resumption: &ResumptionSecret<Client, B>,
    suite: CipherSuite,
    received_at: time::UtcDateTime,
    authenticated_at: time::UtcDateTime,
    early_data: bool,
    selected_protocol: Option<&ProtocolName<Bytes>>,
    peer_parameters: &Bytes,
    identity: &SubjectPublicKey,
) -> StoredTicket {
    StoredTicket {
        ticket: Bytes::copy_from_slice(received.ticket()),
        psk: resumption.ticket_psk(received.ticket_nonce()),
        suite,
        ticket_age_add: received.ticket_age_add(),
        lifetime: received.ticket_lifetime(),
        received_at,
        early_data,
        application_protocol: selected_protocol.map(|protocol| {
            // invariant: `protocol.name()` was already validated as a `ProtocolName`.
            ProtocolName::new(Bytes::copy_from_slice(protocol.name()))
                .expect("a valid protocol name")
        }),
        transport_parameters: Bytes::copy_from_slice(peer_parameters),
        identity: identity.clone(),
        authenticated_at,
    }
}

/// A copy of a PSK, which the chain consumes.
fn copy_psk(psk: &ResumptionPsk) -> ResumptionPsk {
    // invariant: the bytes come from a `Secret`.
    ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
}
