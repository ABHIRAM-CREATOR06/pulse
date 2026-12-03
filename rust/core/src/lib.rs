//! Shared, platform-independent behavior for Pulse clients.
//!
//! This crate must run on the message plaintext before encryption. It is not
//! used by the relay and must never be used to log message content.

pub mod account;
pub mod addressing;
pub mod atproto;
pub mod dlp;
pub mod messaging;
pub mod relay_auth;
pub mod relay_client;
pub mod signal;
pub mod vault;
