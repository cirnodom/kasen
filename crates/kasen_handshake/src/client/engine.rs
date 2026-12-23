//! The client's handshake engine.
//!
//! [`ClientHandshake`] is the start state of a TLS 1.3 handshake for a QUIC
//! client connecting to a [`ServerTarget`], and implements
//! [`ClientHandshakeSteps`]. Like the server's engine, it owns the backend
//! and the client's capabilities, and each step is an async function that
//! takes the state before it by value, receives the connection as one access,
//! lent on every poll, whose family has the [`ClientHandshakeCapability`],
//! and runs until the connection has something to do. That family has the
//! [CRYPTO streams](crate::crypto_stream) and a [`ClientTransport`], which
//! gives the client's transport parameters and checks the server's. The
//! engine reads and writes the bytes of the current level only, and moves
//! each stream to the next level as a separate step (RFC 9001 §4.1.3).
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
//! taking the state, and their extension traits.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use crate::{
    alert::CallsForAlert,
    cipher_suite::CipherSuite,
    client::{
        checks::{client_hello::EarlyDataOffered, server_hello::ServerHelloRead},
        handshake::{
            ClientAlertError, ClientHandshakeCapability, ClientHandshakeSettings, ClientTransport,
            EncryptedExtensionsRead, ServerFinishedRead, ServerIdentity,
        },
    },
    crypto::TlsCrypto,
    handshake::HandshakeError,
};
use nitori_call::{LentAccess, call};
use nitori_crypto::NamedGroup;

#[cfg(doc)]
use crate::{
    client::{
        ServerTarget, identity::ClientCertificateSelection, offering::Offering,
        ticket::ClientTicketStore,
    },
    verify::CertificateVerifier,
};

mod handshake;
#[cfg(test)]
mod tests;

pub use handshake::{
    ClientHandshake, ClientHandshakeCompletedState, ClientHelloWrittenState,
    EncryptedExtensionsReadState, HelloRetryRequestReadState, RetriedClientHelloWrittenState,
    ServerFinishedReadState, ServerHelloReadState,
};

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
