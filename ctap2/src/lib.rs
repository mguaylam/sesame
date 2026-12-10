//! A small, synchronous CTAP 2.1 client for managing FIDO2 authenticators.
//!
//! This crate knows nothing about GTK. It covers what a key manager needs:
//! `authenticatorGetInfo`, `authenticatorClientPIN` and
//! `authenticatorCredentialManagement`, over any [`Transport`].
//!
//! It deliberately does not implement `authenticatorReset` or
//! `authenticatorConfig`: an application built on it cannot wipe a key or
//! change its configuration by mistake.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod transport;

pub use transport::{Command, Transport};
