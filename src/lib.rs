#![forbid(unsafe_code)]

//! Shared cryptographic building blocks for Entra-compatible services.
//!
//! The optional `ci` module is a synthetic, deliberately incomplete protocol
//! backend for downstream integration tests. It is not an identity provider.

pub mod crypto;

#[cfg(feature = "ci")]
pub mod ci;
