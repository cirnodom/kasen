//! The server's handshake engine.
//!
//! [`ServerHandshake`] is the start state of a TLS 1.3 handshake for a QUIC
//! server, from the ClientHello to the session tickets, and implements
//! [`ServerHandshakeSteps`]. It owns the backend and the server's
//! capabilities. Each step receives the connection as one access, lent on
//! every poll, whose family has the [`ServerHandshakeCapability`] (see
//! [`engine`](crate::engine)): the CRYPTO streams and a [`ServerTransport`],
//! whose [`ServerTransport::negotiate`] checks the client's transport
//! parameters and gives the server's own.
//!
//! The first ClientHello is read before the engine runs, by
//! [`read_first_client_hello`]: it needs only the limits on messages, not
//! the engine's state, so a server can read it, and decide what to do with
//! the connection, before it builds the engine. The steps go:
//!
//! 1. [`write_server_hello`](ServerHandshakeSteps::write_server_hello)
//!    takes the [`FirstClientHello`], opens its layers, selects the target
//!    and chooses the cipher suite and group; when the client sent no key
//!    share of that group, it writes a HelloRetryRequest and returns
//!    [`ServerHelloWriteOutcome::HelloRetryRequest`] with
//!    [`HelloRetryRequestWritten`]. Otherwise it opens any offered ticket and
//!    checks its binder, negotiates the transport parameters, admits 0-RTT
//!    only when the handshake, the connection and the ticket policy all
//!    agree, writes the ServerHello and returns
//!    [`ServerHelloWriteOutcome::ServerHello`] with [`ServerHelloWritten`].
//! 2. [`read_retried_client_hello`](ServerHandshakeSteps::read_retried_client_hello)
//!    follows a HelloRetryRequest: it reads the second ClientHello, opens
//!    its layers with what opening the first gave, and checks that the
//!    chosen cipher suite, requested key share group and selected
//!    application protocol still hold.
//! 3. [`write_retried_server_hello`](ServerHandshakeSteps::write_retried_server_hello)
//!    continues after the second ClientHello: it opens any offered ticket and
//!    checks its binder, negotiates the transport parameters (without
//!    admitting 0-RTT), writes the ServerHello and returns
//!    [`ServerHelloWritten`].
//! 4. [`write_server_finished`](ServerHandshakeSteps::write_server_finished)
//!    moves both streams to Handshake, writes EncryptedExtensions and,
//!    unless it resumed, Certificate and CertificateVerify, whose signature
//!    may wait; it writes its Finished and returns the
//!    [`OneRttSendTrafficSecret`].
//! 5. [`read_client_finished`](ServerHandshakeSteps::read_client_finished)
//!    reads the client's Finished: the handshake is complete, and it returns
//!    [`ServerHandshakeCompleted`] with the exporter and the client's 1-RTT
//!    secret, which it held back until now (RFC 9001 §5.7).
//! 6. [`write_next_ticket`](ServerHandshakeSteps::write_next_ticket) moves
//!    both streams to 1-RTT on the first call and writes the next session
//!    ticket of its ticket policy, returning `None` when done; it issues
//!    none when the client did not name psk_dhe_ke (RFC 9846 §4.3.9). Individual
//!    ticket sealing failures are returned as
//!    [`TicketWriteOutcome::Failed`] without closing the connection.
//!
//! A failure ends the handshake with a [`HandshakeError`]; a ClientHello
//! with a non-empty legacy_session_id ends it with
//! [`HandshakeError::ProtocolViolation`] (RFC 9001 §8.4), the first one
//! already in [`read_first_client_hello`].
//!
//! This version neither opens encrypted layers nor asks for a client
//! certificate: it takes layers whose confirmation and retry
//! configurations, and a peer authentication whose request, are
//! [`!`], so those steps have no values to act on.
//!
//! [`read_first_client_hello`] is a `nitori_call` operation, and `#[call]`
//! generates [`ReadFirstClientHello`] and its extension trait.
//! `#[call]` cannot be written on the methods of a trait. Each step is also
//! a `nitori_call` operation for every [`ServerHandshakeSteps`], through
//! [`write_server_hello_step`], [`read_retried_client_hello_step`],
//! [`write_retried_server_hello_step`], [`write_server_finished_step`],
//! [`read_client_finished_step`] and [`write_next_ticket_step`]: `#[call]`
//! generates their operation structs ([`WriteServerHelloStep`] and so on),
//! each with a `new` constructor taking the state, and their extension
//! traits. `#[capability]` generates `ServerTransportExt` and
//! `ServerTransportViewExt`.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use crate::{
    alert::{AlertDescription, CallsForAlert},
    cipher_suite::CipherSuite,
    crypto::TlsCrypto,
    engine::{
        CryptoInput, CryptoOutput, HandshakeError, LegacySessionIdError, ResumptionScope,
        split_read,
    },
    extension::OpaqueData,
    message::{
        HandshakeMessage, MessageLimits, ReceivedMessageType,
        client_hello::{
            ClientHello,
            codec::{ReadClientHelloError, read_client_hello},
        },
        codec::{ReadHandshakeMessageError, read_expected_handshake_message},
    },
    schedule::{
        Exporter, HandshakeTrafficSecrets, OneRttReceiveTrafficSecret, OneRttSendTrafficSecret,
        ZeroRttReceiveTrafficSecret,
    },
    server::{targets::SelectedTarget, ticket::TicketState},
};
use bytes::Bytes;
use core::{pin::Pin, time::Duration};
use nitori_call::{LentAccess, ReceiverFamily, call, capability};
use nitori_crypto::{AeadAlgorithm, NamedGroup, RandomError};
use nitori_io::{Read, Write};
use snafu::Snafu;

mod alerts;
mod handshake;

pub use alerts::{RequiredExtension, ServerAlertError};
pub use handshake::{
    HelloRetryRequestWrittenState, RetriedClientHelloReadState, ServerFinishedWrittenState,
    ServerHandshake, ServerHandshakeCompletedState, ServerHelloWrittenState,
};

/// The connection's side of the transport parameters, as a server's
/// handshake asks for it.
///
/// `T` is the type of the server's selected target.
#[capability]
pub trait ServerTransport<T>: ReceiverFamily {
    /// A failure, such as TRANSPORT_PARAMETER_ERROR.
    type Error;

    /// Returns the [`ResumptionScope`] used by the current connection to open
    /// tickets offered by the client.
    fn resumption_scope<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> ResumptionScope
    where
        Self: 'v;

    /// Checks `peer`, the client's `quic_transport_parameters`, records
    /// what the connection learns from them, and gives the server's own,
    /// for `selected`, the target and application protocol. `resumed` is
    /// what the ticket the server resumes with recorded, against which the
    /// connection decides whether 0-RTT is compatible (RFC 9000 §7.4.1,
    /// RFC 9001 §4.6.3).
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn negotiate<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
        selected: &SelectedTarget<T>,
        resumed: Option<&TicketState<T>>,
    ) -> Result<Negotiated, Self::Error>
    where
        Self: 'v;
}

/// What the connection answers to [`ServerTransport::negotiate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The server's own transport parameters, for EncryptedExtensions.
    pub local: OpaqueData<Bytes>,
    /// Whether the connection accepts 0-RTT with the ticket: its transport
    /// parameters and the application's configuration are compatible with
    /// what the ticket recorded, and `local` does not lower the limits
    /// 0-RTT relies on. Without a ticket it is not read.
    pub early_data: bool,
    /// The [`ResumptionScope`] negotiated after the handshake to issue new
    /// tickets under, which will be written into
    /// [`Resumable::scope`](crate::server::ticket::Resumable::scope).
    pub resumption_scope: ResumptionScope,
}

/// The fixed choices of a server's handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHandshakeSettings {
    /// The limits on the messages the server receives after the first
    /// ClientHello, which [`read_first_client_hello`] reads with limits of
    /// its own.
    pub limits: MessageLimits,
    /// How far the age a client states for its ticket may be from the age
    /// the server measures for 0-RTT to be admitted (RFC 9846 §8.3); 10
    /// seconds by default.
    pub ticket_age_tolerance: Duration,
    /// The maximum time after a full authentication that resumed
    /// connections may continue to resume or issue tickets without
    /// re-authenticating; 7 days by default, or `None` for no limit.
    pub max_resumption_lifetime: Option<Duration>,
}

impl ServerHandshakeSettings {
    /// The default maximum time over which resumed connections can continue
    /// to issue new tickets without re-authenticating: 7 days.
    pub const DEFAULT_MAX_RESUMPTION_LIFETIME: Duration = Duration::from_secs(7 * 86_400);
}

impl Default for ServerHandshakeSettings {
    fn default() -> Self {
        Self {
            limits: MessageLimits::default(),
            ticket_age_tolerance: Duration::from_secs(10),
            max_resumption_lifetime: Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME),
        }
    }
}

/// Everything a server's handshake asks of the connection, on one family:
/// the CRYPTO bytes it reads and writes, the moves of their levels, and the
/// transport parameters.
///
/// `T` is the type of the server's selected target. It is implemented for
/// every family with [`CryptoInput`], [`CryptoOutput`] and
/// [`ServerTransport`] whose failures to read, to move the input's level and
/// to write convert into the error of [`ServerTransport`]; the three
/// conversions are its methods.
pub trait ServerHandshakeCapability<T>: CryptoInput + CryptoOutput + ServerTransport<T> {
    /// Converts a failure to read CRYPTO bytes.
    fn convert_read_error(error: <Self as Read>::Error) -> <Self as ServerTransport<T>>::Error;

    /// Converts a failure to move the input to a level.
    fn convert_level_error(
        error: <Self as CryptoInput>::LevelError,
    ) -> <Self as ServerTransport<T>>::Error;

    /// Converts a failure to write CRYPTO bytes.
    fn convert_write_error(
        error: <Self as Write<()>>::Error,
    ) -> <Self as ServerTransport<T>>::Error;
}

impl<T, W> ServerHandshakeCapability<T> for W
where
    W: CryptoInput + CryptoOutput + ServerTransport<T>,
    <W as Read>::Error: Into<<W as ServerTransport<T>>::Error>,
    <W as CryptoInput>::LevelError: Into<<W as ServerTransport<T>>::Error>,
    <W as Write<()>>::Error: Into<<W as ServerTransport<T>>::Error>,
{
    fn convert_read_error(error: <W as Read>::Error) -> <W as ServerTransport<T>>::Error {
        error.into()
    }

    fn convert_level_error(
        error: <W as CryptoInput>::LevelError,
    ) -> <W as ServerTransport<T>>::Error {
        error.into()
    }

    fn convert_write_error(error: <W as Write<()>>::Error) -> <W as ServerTransport<T>>::Error {
        error.into()
    }
}

/// The first ClientHello of a connection, read at Initial by
/// [`read_first_client_hello`]: the message as it arrived and the
/// ClientHello decoded from it.
///
/// Its legacy_session_id is empty, as QUIC requires (RFC 9001 §8.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstClientHello {
    encoded: HandshakeMessage,
    client_hello: ClientHello<Bytes>,
}

impl FirstClientHello {
    /// The message as it arrived, which goes into the transcript.
    pub const fn encoded(&self) -> &HandshakeMessage {
        &self.encoded
    }

    /// The ClientHello decoded from [`FirstClientHello::encoded`].
    pub const fn client_hello(&self) -> &ClientHello<Bytes> {
        &self.client_hello
    }

    /// The message and the ClientHello decoded from it.
    pub fn into_parts(self) -> (HandshakeMessage, ClientHello<Bytes>) {
        (self.encoded, self.client_hello)
    }
}

/// How reading the first ClientHello fails with an alert.
#[derive(Debug, Snafu)]
pub enum ReadFirstClientHelloError {
    /// The handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The message is not a ClientHello that could be read.
    #[snafu(display("ClientHello read failed"))]
    ClientHello {
        /// The failure.
        source: ReadClientHelloError,
    },
}

impl CallsForAlert for ReadFirstClientHelloError {
    /// The alert of the source.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ClientHello { source } => source.alert(),
        }
    }
}

/// Reads the first ClientHello of a connection from the CRYPTO bytes at
/// Initial, within `limits`.
///
/// It needs nothing of the engine, so a server can read the ClientHello
/// before it builds the engine, and hand it to
/// [`ServerHandshakeSteps::write_server_hello`]. A ClientHello sent again
/// after a HelloRetryRequest is read by
/// [`ServerHandshakeSteps::read_retried_client_hello`].
///
/// # Errors
///
/// [`HandshakeError::Alert`] when the message cannot be collected or is not
/// a ClientHello, [`HandshakeError::ProtocolViolation`] when its
/// legacy_session_id is not empty, and [`HandshakeError::Transport`] with
/// the failure of the input.
#[call]
pub async fn read_first_client_hello<W: CryptoInput>(
    host: &mut impl LentAccess<Family = W>,
    limits: MessageLimits,
) -> Result<FirstClientHello, HandshakeError<ReadFirstClientHelloError, <W as Read>::Error>> {
    let encoded =
        read_expected_handshake_message(host, limits, None, &[ReceivedMessageType::ClientHello])
            .await
            .map_err(|error| match split_read(error) {
                Ok(source) => alert(ReadFirstClientHelloError::Message { source }),
                Err(source) => HandshakeError::Transport { source },
            })?;
    let client_hello = read_client_hello(&mut encoded.encoded().clone())
        .map_err(|source| alert(ReadFirstClientHelloError::ClientHello { source }))?;
    check_session_id(&client_hello)?;
    Ok(FirstClientHello {
        encoded,
        client_hello,
    })
}

/// The steps of a server's handshake, implemented by the engine's start
/// state.
///
/// Each step takes the state the step before returned by value, with the
/// connection as an access whose family `W` has the
/// [`ServerHandshakeCapability`]; it runs until the connection has
/// something to install and returns that with the state of the next step.
/// The family is a parameter of each step, so no state depends on it. Every
/// step fails with the same [`HandshakeError`].
///
/// The steps are async functions of the trait, so code generic over the
/// trait cannot name their futures, nor require that they be `Send`.
#[allow(async_fn_in_trait)]
pub trait ServerHandshakeSteps: Sized {
    /// The backend, which the exporter keeps.
    type Crypto: TlsCrypto;

    /// The type of the selected target.
    type Target;

    /// The server's failure, which names its alert; a failure to read the
    /// first ClientHello converts into it.
    type AlertError: CallsForAlert + From<ReadFirstClientHelloError>;

    /// A non-fatal failure when issuing a single session ticket.
    type TicketIssueError;

    /// The state after a HelloRetryRequest is written.
    type HelloRetryRequestWrittenState;

    /// The state after the second ClientHello is read following a
    /// HelloRetryRequest.
    type RetriedClientHelloReadState;

    /// The state after the ServerHello is written.
    type ServerHelloWrittenState;

    /// The state after the server's Finished is written.
    type ServerFinishedWrittenState;

    /// The state after the client's Finished is verified.
    type ServerHandshakeCompletedState;

    /// Continues from `first`, writing either a HelloRetryRequest when the
    /// client sent no key share of the chosen group, or the ServerHello after
    /// negotiating the transport parameters.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn write_server_hello<W: ServerHandshakeCapability<Self::Target>>(
        self,
        first: FirstClientHello,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloWriteOutcome<
            Self::Target,
            Self::HelloRetryRequestWrittenState,
            Self::ServerHelloWrittenState,
        >,
        StepError<Self, W>,
    >;

    /// Reads and validates the second ClientHello sent in response to a
    /// HelloRetryRequest.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_retried_client_hello<W: ServerHandshakeCapability<Self::Target>>(
        state: Self::HelloRetryRequestWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloReadState, StepError<Self, W>>;

    /// Negotiates the transport parameters for the second ClientHello and
    /// writes the ServerHello.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn write_retried_server_hello<W: ServerHandshakeCapability<Self::Target>>(
        state: Self::RetriedClientHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (
            ServerHelloWritten<Self::Target>,
            Self::ServerHelloWrittenState,
        ),
        StepError<Self, W>,
    >;

    /// Moves both streams to Handshake and writes the server's flight up to
    /// its Finished.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_server_finished<W: ServerHandshakeCapability<Self::Target>>(
        state: Self::ServerHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(OneRttSendTrafficSecret, Self::ServerFinishedWrittenState), StepError<Self, W>>;

    /// Reads and verifies the client's Finished.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn read_client_finished<W: ServerHandshakeCapability<Self::Target>>(
        state: Self::ServerFinishedWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (
            ServerHandshakeCompleted<Self::Crypto, Self::Target>,
            Self::ServerHandshakeCompletedState,
        ),
        StepError<Self, W>,
    >;

    /// Moves both streams to 1-RTT on the first call and writes the next
    /// session ticket, returning `None` when no more tickets are to be
    /// issued.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes for CRYPTO stream or level-move
    /// failures. Individual ticket generation or sealing failures are
    /// reported as [`TicketWriteOutcome::Failed`] without closing the
    /// connection.
    #[allow(clippy::type_complexity)]
    async fn write_next_ticket<W: ServerHandshakeCapability<Self::Target>>(
        state: Self::ServerHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        Option<(
            TicketWriteOutcome<Self::TicketIssueError>,
            Self::ServerHandshakeCompletedState,
        )>,
        StepError<Self, W>,
    >;
}

/// How a step of `E` fails on the family `W`.
type StepError<E, W> = HandshakeError<
    <E as ServerHandshakeSteps>::AlertError,
    <W as ServerTransport<<E as ServerHandshakeSteps>::Target>>::Error,
>;

/// What [`ServerHandshakeSteps::write_server_hello`] returns when the
/// server sends a HelloRetryRequest instead of a ServerHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloRetryRequestWritten<T> {
    /// The cipher suite selected for the handshake.
    pub cipher_suite: CipherSuite,
    /// The key exchange group asked of the client.
    pub key_share_group: NamedGroup,
    /// The selected target and application protocol, which hold for the
    /// rest of the handshake.
    pub selected: SelectedTarget<T>,
}

/// What [`ServerHandshakeSteps::write_server_hello`] wrote: either a
/// HelloRetryRequest (requiring a second ClientHello) or the ServerHello
/// itself.
#[allow(clippy::large_enum_variant)]
pub enum ServerHelloWriteOutcome<T, R, S> {
    /// The server sent a HelloRetryRequest and awaits the retried ClientHello.
    HelloRetryRequest(HelloRetryRequestWritten<T>, R),
    /// The server sent a ServerHello with Handshake traffic secrets.
    ServerHello(ServerHelloWritten<T>, S),
}

/// What [`ServerHandshakeSteps::write_server_hello`] or
/// [`ServerHandshakeSteps::write_retried_server_hello`] returns: the Handshake
/// traffic secrets, the selected target with its application protocol and,
/// when the server admitted 0-RTT, the secret to receive 0-RTT with.
///
/// `T` is the type of the selected target.
#[doc(alias = "HandshakeTrafficSecrets")]
pub struct ServerHelloWritten<T> {
    /// The AEAD of the cipher suite, for every secret of the handshake.
    pub aead: AeadAlgorithm,
    /// The Handshake traffic secrets.
    pub secrets: HandshakeTrafficSecrets,
    /// The selected target and application protocol, which hold for the
    /// rest of the handshake.
    pub selected: SelectedTarget<T>,
    /// The 0-RTT secret, `None` when 0-RTT is not admitted.
    pub zero_rtt: Option<ZeroRttReceiveTrafficSecret>,
}

/// What [`ServerHandshakeSteps::read_client_finished`] returns: the client's
/// Finished is verified, and the handshake is complete.
///
/// `C` is the backend and `T` the type of the selected target.
pub struct ServerHandshakeCompleted<C: TlsCrypto, T> {
    /// The client's 1-RTT secret, the server's to receive with.
    pub one_rtt_receive: OneRttReceiveTrafficSecret,
    /// The exporter of the connection.
    pub exporter: Exporter<C>,
    /// The selected target and application protocol.
    pub selected: SelectedTarget<T>,
    /// Whether the server authenticated with the PSK of a ticket.
    pub resumed: bool,
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::write_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
    first: FirstClientHello,
) -> Result<
    ServerHelloWriteOutcome<
        <E as ServerHandshakeSteps>::Target,
        <E as ServerHandshakeSteps>::HelloRetryRequestWrittenState,
        <E as ServerHandshakeSteps>::ServerHelloWrittenState,
    >,
    StepError<E, W>,
>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    tls.write_server_hello(first, host).await
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::read_retried_client_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn read_retried_client_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ServerHandshakeSteps>::HelloRetryRequestWrittenState,
) -> Result<<E as ServerHandshakeSteps>::RetriedClientHelloReadState, StepError<E, W>>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    E::read_retried_client_hello(state, host).await
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::write_retried_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_retried_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ServerHandshakeSteps>::RetriedClientHelloReadState,
) -> Result<
    (
        ServerHelloWritten<<E as ServerHandshakeSteps>::Target>,
        <E as ServerHandshakeSteps>::ServerHelloWrittenState,
    ),
    StepError<E, W>,
>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    E::write_retried_server_hello(state, host).await
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::write_server_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_server_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ServerHandshakeSteps>::ServerHelloWrittenState,
) -> Result<
    (
        OneRttSendTrafficSecret,
        <E as ServerHandshakeSteps>::ServerFinishedWrittenState,
    ),
    StepError<E, W>,
>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    E::write_server_finished(state, host).await
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::read_client_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_client_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ServerHandshakeSteps>::ServerFinishedWrittenState,
) -> Result<
    (
        ServerHandshakeCompleted<
            <E as ServerHandshakeSteps>::Crypto,
            <E as ServerHandshakeSteps>::Target,
        >,
        <E as ServerHandshakeSteps>::ServerHandshakeCompletedState,
    ),
    StepError<E, W>,
>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    E::read_client_finished(state, host).await
}

/// A step of a server's handshake as an operation: see
/// [`ServerHandshakeSteps::write_next_ticket`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_next_ticket_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ServerHandshakeSteps>::ServerHandshakeCompletedState,
) -> Result<
    Option<(
        TicketWriteOutcome<<E as ServerHandshakeSteps>::TicketIssueError>,
        <E as ServerHandshakeSteps>::ServerHandshakeCompletedState,
    )>,
    StepError<E, W>,
>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    E::write_next_ticket(state, host).await
}

/// How issuing a single session ticket failed without closing the connection.
#[derive(Debug, Snafu)]
#[snafu(module(ticket_issue_error), visibility(pub(crate)))]
pub enum TicketIssueError<K> {
    /// The backend gave no random bytes for `ticket_age_add`.
    #[snafu(display("ticket random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// The ticket policy could not seal the ticket.
    #[snafu(display("ticket sealing failed"))]
    Seal {
        /// The failure.
        source: K,
    },
}

/// The outcome of trying to issue one session ticket in
/// [`ServerHandshakeSteps::write_next_ticket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketWriteOutcome<E> {
    /// One `NewSessionTicket` was written to the 1-RTT CRYPTO stream.
    Issued,
    /// Issuing this ticket failed and was skipped; the connection stays open.
    Failed(E),
}

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

/// Checks that a ClientHello does not ask for the middlebox compatibility
/// mode (RFC 9001 §8.4).
fn check_session_id<F, E>(hello: &ClientHello<Bytes>) -> Result<(), HandshakeError<F, E>> {
    LegacySessionIdError::check(*hello.legacy_session_id()).map_err(|source| {
        HandshakeError::ProtocolViolation {
            source: source.into(),
        }
    })
}
