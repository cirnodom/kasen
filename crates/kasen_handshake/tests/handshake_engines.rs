//! The server's and the client's handshake engines run against each other,
//! over CRYPTO streams in memory.
//!
//! Each side has a byte buffer per level for what it receives and for what
//! it sends; between polls, what one side sent moves to the other side's
//! buffers of the same level, where a test may change it on the way. The
//! server presents an Ed25519 certificate for example.com, issued by an
//! Ed25519 root that the client's verifier alone trusts; both are built
//! here and signed with nitori_crypto_aws_lc.
#![feature(impl_trait_in_assoc_type, yield_expr)]

mod common;

/// The calls under test: the engines' steps, one after another.
mod steps {
    pub use crate::common::steps::*;
    pub use kasen_handshake::{client::engine::ClientHandshake, server::engine::ServerHandshake};
}

#[path = "handshake_engines/suite.rs"]
mod suite;
