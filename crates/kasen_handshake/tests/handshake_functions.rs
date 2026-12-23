//! The tests of `handshake_engines.rs` and of `rustls_peers.rs` on the
//! handshake functions, and tests of what the functions alone do: they check
//! the host's configuration, report failures and outlive the handshake.
#![feature(impl_trait_in_assoc_type, yield_expr)]

mod common;

/// The functions under test.
mod under_test {
    pub use kasen_handshake::{client::handshake as client, server::handshake as server};
}

#[path = "handshake_functions/calls.rs"]
mod steps;

#[path = "rustls_peers/suite.rs"]
mod rustls_peers;
#[macro_use]
#[path = "handshake_engines/suite.rs"]
mod suite;

// After the macros of `suite`, which these use.
#[path = "handshake_functions/closing.rs"]
mod closing;
#[path = "handshake_functions/configuration.rs"]
mod configuration;
#[path = "handshake_functions/waiting.rs"]
mod waiting;
