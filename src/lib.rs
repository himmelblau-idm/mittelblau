#![forbid(unsafe_code)]

//! Mittelblau: an Entra ID-compatible server implementation.
//!
//! The currently implemented protocol subset is exposed through `server`.
//! Local MFA, directory adapters and encrypted snapshots are optional library APIs.
//! Remaining protocol/integration work is tracked in docs/RESEARCH.md.
pub mod crypto;
pub mod server;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
