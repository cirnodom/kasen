//! What the handshake functions of both sides share.
//!
//! [`server::handshake`](fn@crate::server::handshake) and
//! [`client::handshake`](fn@crate::client::handshake) run the handshake of
//! a side from its first message to its last. They take the connection as an
//! access by value, lent on every poll, and the side's configuration.
//!
//! Before it reads or writes any handshake data, a function checks what the
//! host set up. A mistake there ends it with
//! [`RunHandshakeError::Configuration`], which gives the connection and the
//! configuration back: the connection is still open, and the host may correct
//! the mistake and run the handshake again. Every later failure is
//! [`RunHandshakeError::Handshake`]. It is reported to the connection, which
//! closes, unless the connection had closed before.
//!
//! The functions are conveniences. They are written with the public parts of
//! this crate alone: the messages, the checks of
//! [`server`](crate::server) and [`client::checks`](crate::client::checks)
//! and the key schedule those lead to. An application that needs another
//! order writes its own function with the same parts.
//!
//! While a function waits for a service outside the connection, such as a
//! signature or the verification of a certificate, it also waits for the
//! connection to close, with `poll_closing` of
//! [`ServerConnection`](crate::server::handshake::ServerConnection) or
//! [`ClientConnection`](crate::client::handshake::ClientConnection). A
//! function of the application's own does the same, or it stays until the
//! service answers although the connection has closed. In every poll it asks
//! the service first, and `poll_closing` while the service is pending. Before
//! it reports a failure with `fail` it asks `closed`: when the connection has
//! closed already, that error is the failure, and nothing is reported. A close
//! after `complete` is not a failure.
//!
//! Dropping the future of a service cancels the request: nobody takes its
//! answer any more. What it had done by then, such as recording a ticket as
//! used, may stay.

// The extension traits `#[capability]` generates have no documentation
// comments; the traits describe their methods.
#![allow(missing_docs)]

use crate::{
    engine::{CryptoLevel, HandshakeError},
    extension::alpn::ProtocolName,
};
use bytes::Bytes;
use core::{fmt, pin::Pin};
use nitori_call::{ReceiverFamily, capability};
use snafu::Snafu;

/// The room a connection has for the CRYPTO bytes it receives, as the host
/// set it up.
///
/// CRYPTO has no flow control: a connection that receives more than it can
/// buffer closes with CRYPTO_BUFFER_EXCEEDED (RFC 9000 §7.5), so a window
/// smaller than the longest message of its level fails midway.
#[capability]
pub trait CryptoReceiveWindow: ReceiverFamily {
    /// A window that is not large enough, or is not provided for.
    type WindowError;

    /// Checks that the window of `level`, if it is open, or what the
    /// connection was given to open it with holds `required` bytes.
    ///
    /// It opens no window and changes nothing. A handshake asks with
    /// [`MessageLimits::server_receive_window`](crate::message::MessageLimits::server_receive_window)
    /// or
    /// [`MessageLimits::client_receive_window`](crate::message::MessageLimits::client_receive_window).
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn check_receive_window<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        level: CryptoLevel,
        required: usize,
    ) -> Result<(), Self::WindowError>
    where
        Self: 'v;
}

/// Changes the configuration of a connection of the family `W` for the
/// application protocol the handshake negotiated, such as the scheduling and
/// the buffers of its streams.
///
/// A handshake function calls it once, as soon as the protocol is known:
/// before the connection has keys that let the application send or receive,
/// but for 0-RTT a client sent, whose streams exist by then. `()` changes
/// nothing. `E` is the error of the connection.
pub trait ProtocolConfiguration<W: ReceiverFamily, E> {
    /// Configures the connection for `protocol`, `None` when the client
    /// offered no application protocols.
    ///
    /// # Errors
    ///
    /// The error the connection closes with.
    fn configure<'v>(
        self,
        view: Pin<&mut W::ReceiverView<'v>>,
        protocol: Option<&ProtocolName<Bytes>>,
    ) -> Result<(), E>
    where
        W: 'v;
}

impl<W: ReceiverFamily, E> ProtocolConfiguration<W, E> for () {
    fn configure<'v>(
        self,
        _view: Pin<&mut W::ReceiverView<'v>>,
        _protocol: Option<&ProtocolName<Bytes>>,
    ) -> Result<(), E>
    where
        W: 'v,
    {
        Ok(())
    }
}

/// How a handshake function ends without a completed handshake.
///
/// `R` gives back what the function took, a [`ReturnedHandshakeError`]; `F`
/// is the side's failure, and `E` the error of the connection, as in
/// [`HandshakeError`].
#[derive(Debug, Snafu)]
pub enum RunHandshakeError<R, F, E> {
    /// The host's configuration has a mistake. No handshake data was read or
    /// written, and the connection is open.
    #[snafu(display("handshake not started"))]
    Configuration {
        /// The mistake, with the connection and the configuration.
        source: R,
    },
    /// The handshake failed, or the connection closed before it completed.
    /// The connection has a reason to close, or closes as for a handshake
    /// given up.
    #[snafu(display("handshake not completed"))]
    Handshake {
        /// The failure.
        source: HandshakeError<F, E>,
    },
}

/// A mistake in what the host set up for a handshake, with what the handshake
/// function took.
///
/// Dropping `io` gives the handshake up, as dropping the future of the
/// function does; keeping the error does not, though the connection goes on
/// and may close meanwhile.
#[derive(Snafu)]
#[snafu(display("handshake configuration cannot be used"))]
pub struct ReturnedHandshakeError<I, C, H> {
    /// The connection.
    pub io: I,
    /// The configuration, unchanged.
    pub config: C,
    /// What is wrong.
    pub source: H,
}

/// Shows the mistake alone, so `I` and `C` need not be [`Debug`](fmt::Debug).
impl<I, C, H: fmt::Debug> fmt::Debug for ReturnedHandshakeError<I, C, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReturnedHandshakeError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
