//! The server's handshake as one function.
//!
//! [`handshake`](fn@handshake) runs from the first ClientHello to the last
//! session ticket. It takes the connection, an access whose family is a
//! [`ServerConnection`], and a [`ServerHandshakeConfiguration`]: the backend,
//! the capabilities of [`server`](crate::server) and the host's observers.
//! See [`handshake`](crate::handshake) for how it fails.
//!
//! [`check_configuration`] is the check it makes before anything else, for a
//! handshake function written outside the crate.

// As in the module `engine`.
#![allow(missing_docs)]

use crate::{
    crypto::TlsCrypto,
    engine::{CryptoLevel, HandshakeError},
    handshake::{CryptoReceiveWindow, ReturnedHandshakeError, RunHandshakeError},
    message::MessageLimits,
    schedule::OneRttSendTrafficSecret,
    server::{
        engine::{
            FirstClientHello, ServerAlertError, ServerHandshakeCapability,
            ServerHandshakeCompleted, ServerHandshakeSettings, ServerHelloWritten, ServerTransport,
            TicketIssueError,
        },
        identity::CertificateSelection,
        layers::HelloLayers,
        targets::TargetSelection,
    },
};
use alloc::sync::Arc;
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use nitori_call::{LentAccess, ReceiverAccess, ReceiverFamily, capability};
use nitori_crypto::{AeadAlgorithm, SigningKey};
use snafu::{ResultExt, Snafu, ensure};

mod function;

pub use function::handshake;

/// Where the first ClientHello of a connection is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstMessage {
    /// Nothing has read it: the handshake reads it from the CRYPTO bytes.
    NotRead,
    /// It was read before the handshake.
    Read(FirstClientHello),
    /// Its bytes were read, and what they held is not here. They do not come
    /// again.
    ReadElsewhere,
}

/// Gives a handshake the first ClientHello, which a server may have read
/// before the connection existed.
#[capability]
pub trait FirstMessageSource: ReceiverFamily {
    /// Whether [`take_first_message`](Self::take_first_message) would answer
    /// [`FirstMessage::ReadElsewhere`]. It takes nothing.
    fn first_message_read_elsewhere<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> bool
    where
        Self: 'v;

    /// Takes the first message. After [`FirstMessage::Read`], the answer is
    /// [`FirstMessage::ReadElsewhere`].
    fn take_first_message<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> FirstMessage
    where
        Self: 'v;
}

/// Everything the server's handshake function asks of the connection: beyond
/// the CRYPTO bytes and the transport parameters, what the connection takes
/// from the handshake.
///
/// `C` is the backend, `T` the type of the selected target, and `F` the
/// failure the connection may be closed with, the same as in the
/// [`HandshakeError`] of the handshake.
#[capability]
pub trait ServerConnection<C: TlsCrypto, T, F>:
    ServerHandshakeCapability<T> + CryptoReceiveWindow + FirstMessageSource
{
    /// Installs the Handshake keys, and the 0-RTT key when the handshake
    /// admits 0-RTT, once the ServerHello is written. The connection opens
    /// its window at Handshake, of at least `receive_window` bytes.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the window is too small,
    /// which [`check_configuration`] tells beforehand.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloWritten<T>,
        receive_window: usize,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Installs the 1-RTT key to send with, once the server's Finished is
    /// written.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn one_rtt_send_key<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Completes the handshake, once the client's Finished is verified:
    /// installs the 1-RTT key to receive with.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the connection has closed.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        completed: ServerHandshakeCompleted<C, T>,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// The error a use of the connection fails with once it has a reason to
    /// close, whoever gave it, or `None` while it is open. It is `Some`
    /// whenever [`poll_closing`](ServerConnection::poll_closing) is ready.
    fn closed<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Option<<Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Ready with the connection's error once it has a reason to close: also
    /// when it had one before the first call, and on every later call. From
    /// then on [`closed`](Self::closed) gives the same error.
    ///
    /// Until then the task of the latest call is woken when the connection
    /// gets a reason to close. That is apart from the task of a waiting read,
    /// as a function may wait for both. The connection may let go of the task
    /// when the access is dropped.
    ///
    /// The handshake function waits for it beside each service outside the
    /// connection, so that a close ends the function although the service
    /// has not answered. It does not wait for it beside a read of CRYPTO
    /// bytes: the connection itself wakes a waiting read when it closes, and
    /// the read fails.
    fn poll_closing<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<<Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Closes the connection, which is open, for `error`: with its alert,
    /// with PROTOCOL_VIOLATION, or as the connection's own error says.
    fn fail<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        error: &HandshakeError<F, <Self as ServerTransport<T>>::Error>,
    ) where
        Self: 'v;
}

/// Learns of session tickets that could not be issued.
///
/// The handshake skips such a ticket and goes on, and the connection does not
/// learn of it. A ticket that is not sent because the connection closes is no
/// failure. `()` ignores the failures. `E` is the failure of the ticket policy
/// to seal a ticket.
pub trait TicketIssueFailureObserver<E> {
    /// A ticket was skipped for `error`.
    fn ticket_issue_failed(&self, error: TicketIssueError<E>);
}

impl<E> TicketIssueFailureObserver<E> for () {
    fn ticket_issue_failed(&self, _error: TicketIssueError<E>) {}
}

impl<E, O: TicketIssueFailureObserver<E> + ?Sized> TicketIssueFailureObserver<E> for &O {
    fn ticket_issue_failed(&self, error: TicketIssueError<E>) {
        (**self).ticket_issue_failed(error);
    }
}

impl<E, O: TicketIssueFailureObserver<E> + ?Sized> TicketIssueFailureObserver<E> for Arc<O> {
    fn ticket_issue_failed(&self, error: TicketIssueError<E>) {
        (**self).ticket_issue_failed(error);
    }
}

/// What a server's handshake is run with.
#[derive(Clone, Copy, Debug)]
pub struct ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U> {
    /// The cryptographic backend, a [`TlsCrypto`].
    pub backend: B,
    /// Which cipher suite and group to use, a
    /// [`ParameterChoice`](crate::server::choice::ParameterChoice).
    pub choice: N,
    /// The session tickets, a
    /// [`TicketPolicy`](crate::server::ticket::TicketPolicy).
    pub tickets: K,
    /// The encrypted layers of the ClientHello, a [`HelloLayers`].
    pub layers: L,
    /// The target the ClientHello asks for, a [`TargetSelection`].
    pub targets: S,
    /// The certificate and its key, a [`CertificateSelection`].
    pub identity: P,
    /// Whether to ask for a client certificate, a
    /// [`PeerAuthentication`](crate::server::peer::PeerAuthentication).
    pub peer: Q,
    /// The time, a [`Clock`](crate::clock::Clock).
    pub clock: Z,
    /// Receives the secrets, a [`KeyLog`](crate::key_log::KeyLog); `()` for
    /// none.
    pub key_log: G,
    /// Learns of tickets that could not be issued, a
    /// [`TicketIssueFailureObserver`]; `()` for none.
    pub ticket_issue_failures: O,
    /// Configures the connection for the selected application protocol, a
    /// [`ProtocolConfiguration`](crate::handshake::ProtocolConfiguration);
    /// `()` for no change.
    pub protocol_configuration: U,
    /// The fixed choices. The limits also hold for the first ClientHello,
    /// when the handshake reads it.
    pub settings: ServerHandshakeSettings,
}

/// A mistake in what the host set up for a server's handshake.
///
/// `W` is the connection's failure to provide a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(server_handshake_configuration_error))]
pub enum ServerHandshakeConfigurationError<W> {
    /// The window at Initial does not hold the longest ClientHello allowed.
    #[snafu(display("receive window at Initial too small"))]
    InitialWindow {
        /// The connection's answer.
        source: W,
    },
    /// The window at Handshake does not hold the longest message allowed.
    #[snafu(display("receive window at Handshake too small"))]
    HandshakeWindow {
        /// The connection's answer.
        source: W,
    },
    /// The first ClientHello was read, and its content is not with the
    /// connection. Only a handshake function that has it can go on.
    #[snafu(display("first ClientHello read elsewhere"))]
    FirstMessageReadElsewhere,
}

/// Checks what the host set up for a server's handshake on `io` with the
/// `limits` of its messages: the receive windows at Initial and Handshake,
/// and whether the first ClientHello can still be had.
///
/// The window at Initial matters also when the first ClientHello has been
/// read, since a second one follows a HelloRetryRequest. The check reads
/// nothing, takes nothing and changes nothing, so it can be repeated. It does
/// not say whether the connection is open.
///
/// # Errors
///
/// [`ServerHandshakeConfigurationError`].
pub fn check_configuration<W>(
    io: &mut impl LentAccess<Family = W>,
    limits: &MessageLimits,
) -> Result<(), ServerHandshakeConfigurationError<W::WindowError>>
where
    W: CryptoReceiveWindow + FirstMessageSource,
{
    use server_handshake_configuration_error::*;
    let mut check = |level| {
        let required = limits.server_receive_window(level);
        io.with(|view| W::check_receive_window(view.into_pin(), level, required))
    };
    check(CryptoLevel::Initial).context(InitialWindowSnafu)?;
    check(CryptoLevel::Handshake).context(HandshakeWindowSnafu)?;
    let read_elsewhere = io.with(|view| W::first_message_read_elsewhere(view.into_pin()));
    ensure!(!read_elsewhere, FirstMessageReadElsewhereSnafu);
    Ok(())
}

/// The failure of a server's handshake with the layers `L`, the targets `S`
/// and the identity `P`, which the connection and the caller share.
pub type SharedServerAlertError<L, S, P> = Arc<
    ServerAlertError<
        <L as HelloLayers>::Error,
        <S as TargetSelection>::Error,
        <<P as CertificateSelection<<S as TargetSelection>::Target>>::Key as SigningKey>::Error,
    >,
>;

/// How [`handshake`](fn@handshake) fails on the access `A` with the
/// configuration `G`, the shared failure `F` and the connection's error `E`.
pub type RunServerHandshakeError<A, G, F, E> = RunHandshakeError<
    ReturnedHandshakeError<
        A,
        G,
        ServerHandshakeConfigurationError<
            <<A as ReceiverAccess>::Family as CryptoReceiveWindow>::WindowError,
        >,
    >,
    F,
    E,
>;
