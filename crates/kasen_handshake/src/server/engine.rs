//! The server's handshake engine.
//!
//! [`ServerHandshake`] is the start state of a TLS 1.3 handshake for a QUIC
//! server, from the ClientHello to the session tickets, and implements
//! [`ServerHandshakeSteps`]. It owns the backend and the server's
//! capabilities. Each step is an async function that takes the state before
//! it by value and runs until the connection has something to do: it returns
//! what the connection installs with the state of the next step. A step
//! receives the connection as one access, lent on every poll, whose family has
//! the [`ServerHandshakeCapability`]: the
//! [CRYPTO streams](crate::crypto_stream) and a [`ServerTransport`], whose
//! [`ServerTransport::negotiate`] checks the client's transport parameters
//! and gives the server's own. The engine reads and writes the bytes of the
//! current level only, and moves each stream to the next level as a separate
//! step (RFC 9001 §4.1.3).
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
//! Each step is also
//! a `nitori_call` operation for every [`ServerHandshakeSteps`], through
//! [`write_server_hello_step`], [`read_retried_client_hello_step`],
//! [`write_retried_server_hello_step`], [`write_server_finished_step`],
//! [`read_client_finished_step`] and [`write_next_ticket_step`]: `#[call]`
//! generates their operation structs ([`WriteServerHelloStep`] and so on),
//! each with a `new` constructor taking the state, and their extension
//! traits. `#[call]` cannot be written on the methods of a trait.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use crate::{
    alert::CallsForAlert,
    cipher_suite::CipherSuite,
    crypto::TlsCrypto,
    handshake::HandshakeError,
    schedule::OneRttSendTrafficSecret,
    server::{
        handshake::{
            Negotiated, ServerAlertError, ServerHandshakeCapability, ServerHandshakeCompleted,
            ServerHandshakeSettings, ServerHelloWritten, ServerTransport, TicketIssueError,
        },
        hello::{FirstClientHello, ReadFirstClientHelloError, check_session_id},
        targets::SelectedTarget,
    },
};
use nitori_call::{LentAccess, call};
use nitori_crypto::NamedGroup;

#[cfg(doc)]
use crate::server::hello::read_first_client_hello;

mod handshake;

pub use handshake::{
    HelloRetryRequestWrittenState, RetriedClientHelloReadState, ServerFinishedWrittenState,
    ServerHandshake, ServerHandshakeCompletedState, ServerHelloWrittenState,
};

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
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

/// The outcome of trying to issue one session ticket in
/// [`ServerHandshakeSteps::write_next_ticket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketWriteOutcome<E> {
    /// One `NewSessionTicket` was written to the 1-RTT CRYPTO stream.
    Issued,
    /// Issuing this ticket failed and was skipped; the connection stays open.
    Failed(E),
}
