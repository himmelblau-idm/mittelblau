#![forbid(unsafe_code)]

//! Mittelblau: an Entra ID-compatible server implementation.
//!
//! The currently implemented protocol subset is exposed through `server`.
//! Additional Entra protocols, directory integration and durable storage are TODO.
pub mod crypto;
pub mod server;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
