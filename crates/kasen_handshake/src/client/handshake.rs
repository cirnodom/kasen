//! The client's handshake as one function.
//!
//! [`handshake`](fn@handshake) runs from the ClientHello until the
//! connection closes, since the server may send session tickets at any time
//! after the handshake completes. It takes the connection, an access whose
//! family is a [`ClientConnection`], and a [`ClientHandshakeConfiguration`]:
//! the backend, the capabilities of [`client`](crate::client), a certificate
//! verifier and the server to connect to. See
//! [`handshake`](crate::handshake) for how it fails.
//!
//! [`check_configuration`] is the check it makes before anything else, for a
//! handshake function written outside the crate.

// As in the module `engine`.
#![allow(missing_docs)]

use crate::{
    client::{
        ServerTarget,
        engine::{
            ClientAlertError, ClientHandshakeCapability, ClientHandshakeSettings, ClientTransport,
            EarlyDataOffered, EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead,
        },
        offering::{InvalidOfferError, Offer, Offering},
    },
    crypto::TlsCrypto,
    engine::{CryptoLevel, HandshakeError},
    extension::alpn::ProtocolNameList,
    handshake::{CryptoReceiveWindow, ReturnedHandshakeError, RunHandshakeError},
    verify::CertificateVerifier,
};
use alloc::sync::Arc;
use bytes::Bytes;
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use nitori_call::{LentAccess, ReceiverAccess, capability};
use nitori_crypto::AeadAlgorithm;
use snafu::{ResultExt, Snafu};

mod function;

pub use function::handshake;

/// Everything the client's handshake function asks of the connection: beyond
/// the CRYPTO bytes and the transport parameters, what the connection takes
/// from the handshake.
///
/// `C` is the backend, and `F` the failure the connection may be closed with,
/// the same as in the [`HandshakeError`] of the handshake.
#[capability]
pub trait ClientConnection<C: TlsCrypto, F>:
    ClientHandshakeCapability + CryptoReceiveWindow
{
    /// Installs the 0-RTT key and what the ticket remembers of the server,
    /// or learns that the ClientHello does not offer 0-RTT, once the
    /// ClientHello is written.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Stops sending 0-RTT, which the server rejected, with a
    /// HelloRetryRequest or in EncryptedExtensions (RFC 9001 §4.6.2). It is
    /// called at most once, and only after 0-RTT was offered.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn reject_early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Installs the Handshake keys, once the ServerHello is read. The
    /// connection opens its window at Handshake, of at least
    /// `receive_window` bytes.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the window is too small,
    /// which [`check_configuration`] tells beforehand.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloRead,
        receive_window: usize,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Completes the handshake, once the client's Finished is written:
    /// installs the 1-RTT keys, and opens the window at 1-RTT, of at least
    /// `receive_window` bytes. `aead` is that of the cipher suite.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the connection has closed
    /// and, as for [`handshake_keys`](Self::handshake_keys), when the window
    /// is too small.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<C>,
        receive_window: usize,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// The error a use of the connection fails with once it has a reason to
    /// close, whoever gave it, or `None` while it is open. It is `Some`
    /// whenever [`poll_closing`](ClientConnection::poll_closing) is ready.
    fn closed<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Option<<Self as ClientTransport>::Error>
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
    ) -> Poll<<Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Closes the connection, which is open, for `error`: with its alert,
    /// with PROTOCOL_VIOLATION, or as the connection's own error says.
    fn fail<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        error: &HandshakeError<F, <Self as ClientTransport>::Error>,
    ) where
        Self: 'v;
}

/// What a client's handshake is run with.
#[derive(Clone, Debug)]
pub struct ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U> {
    /// The cryptographic backend, a [`TlsCrypto`].
    pub backend: B,
    /// What the ClientHello offers, an [`Offering`].
    pub offering: F,
    /// The tickets kept for each server, a
    /// [`ClientTicketStore`](crate::client::ticket::ClientTicketStore).
    pub tickets: K,
    /// Verifies the server's certificate, a [`CertificateVerifier`].
    pub verifier: V,
    /// What to present when the server asks for a certificate, a
    /// [`ClientCertificateSelection`](crate::client::identity::ClientCertificateSelection).
    pub identity: P,
    /// The time, a [`Clock`](crate::clock::Clock).
    pub clock: Z,
    /// Receives the secrets, a [`KeyLog`](crate::key_log::KeyLog); `()` for
    /// none.
    pub key_log: G,
    /// Configures the connection for the application protocol the server
    /// selected, a
    /// [`ProtocolConfiguration`](crate::handshake::ProtocolConfiguration);
    /// `()` for no change.
    pub protocol_configuration: U,
    /// The server to connect to.
    pub target: ServerTarget,
    /// The application protocols to offer, in order of preference.
    pub application_protocols: Option<ProtocolNameList<Bytes>>,
    /// The fixed choices.
    pub settings: ClientHandshakeSettings,
}

/// A mistake in what the host set up for a client's handshake.
///
/// `W` is the connection's failure to provide a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(client_handshake_configuration_error))]
pub enum ClientHandshakeConfigurationError<W> {
    /// The window at Initial does not hold the longest message allowed.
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
    /// The window at 1-RTT does not hold the longest NewSessionTicket
    /// allowed.
    #[snafu(display("receive window at 1-RTT too small"))]
    OneRttWindow {
        /// The connection's answer.
        source: W,
    },
    /// The offering leaves nothing to offer, or contradicts itself.
    #[snafu(display("offer cannot be made"))]
    Offer {
        /// What is wrong with it.
        source: InvalidOfferError,
    },
}

/// Checks what the host set up for a client's handshake on `io` with
/// `config`: the receive windows of every level, and what the ClientHello
/// offers.
///
/// It returns the offer it checked, with the attempt it begins: the handshake
/// goes on with them rather than ask the [`Offering`] again. The check reads
/// nothing, takes no ticket and changes nothing, so it can be repeated. It
/// does not say whether the connection is open.
///
/// # Errors
///
/// [`ClientHandshakeConfigurationError`].
#[allow(clippy::type_complexity)]
pub fn check_configuration<W, B, F, K, V, P, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: &ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
) -> Result<(Offer<B>, F::Attempt), ClientHandshakeConfigurationError<W::WindowError>>
where
    W: CryptoReceiveWindow,
    F: Offering<B>,
    V: CertificateVerifier,
{
    use client_handshake_configuration_error::*;
    let mut check = |level| {
        let required = config.settings.limits.client_receive_window(level);
        io.with(|view| W::check_receive_window(view.into_pin(), level, required))
    };
    check(CryptoLevel::Initial).context(InitialWindowSnafu)?;
    check(CryptoLevel::Handshake).context(HandshakeWindowSnafu)?;
    check(CryptoLevel::OneRtt).context(OneRttWindowSnafu)?;
    config
        .offering
        .offer(&config.backend, &config.target, &config.verifier.support())
        .context(OfferSnafu)
}

/// The failure of a client's handshake with the verifier `V`, which the
/// connection and the caller share.
pub type SharedClientAlertError<V> = Arc<ClientAlertError<<V as CertificateVerifier>::Error>>;

/// How [`handshake`](fn@handshake) fails on the access `A` with the
/// configuration `G`, the shared failure `F` and the connection's error `E`.
pub type RunClientHandshakeError<A, G, F, E> = RunHandshakeError<
    ReturnedHandshakeError<
        A,
        G,
        ClientHandshakeConfigurationError<
            <<A as ReceiverAccess>::Family as CryptoReceiveWindow>::WindowError,
        >,
    >,
    F,
    E,
>;
