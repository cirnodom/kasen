//! The handshake engines against rustls's QUIC connections, in memory.
#![feature(impl_trait_in_assoc_type, yield_expr)]

mod common;

/// The calls under test: the engines' steps, one after another.
mod steps {
    pub use crate::common::steps::*;
    pub use kasen_handshake::{client::engine::ClientHandshake, server::engine::ServerHandshake};
}

#[path = "rustls_peers/suite.rs"]
mod suite;
