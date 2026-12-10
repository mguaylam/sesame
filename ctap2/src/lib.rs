//! A small, synchronous CTAP 2.1 client for managing FIDO2 authenticators.
//!
//! This crate knows nothing about GTK. It covers what a key manager needs:
//! `authenticatorGetInfo`, `authenticatorClientPIN` and
//! `authenticatorCredentialManagement`, over any [`Transport`].
//!
//! It deliberately does not implement `authenticatorReset` or
//! `authenticatorConfig`: an application built on it cannot wipe a key or
//! change its configuration by mistake.
//!
//! Secrets (PINs, shared secrets, PIN tokens) live in buffers that are
//! wiped when dropped, never appear in `Debug` output, and are never
//! logged. Log records carry command names, status codes and lengths only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod authenticator;
mod cbor;
mod credentials;
mod error;
#[cfg(feature = "hid")]
pub mod hid;
mod info;
#[cfg(feature = "pcsc")]
pub mod pcsc;
pub mod pin;
mod status;
#[cfg(any(test, feature = "demo"))]
#[doc(hidden)]
pub mod testing;
pub mod transport;

pub use authenticator::Authenticator;
pub use credentials::{Credential, CredentialId, CredentialsMetadata, RelyingParty, User};
pub use error::{Error, Result};
pub use info::{Aaguid, AuthenticatorInfo};
pub use pin::{Permissions, Pin, PinError, PinRetries, PinToken};
pub use status::Status;
pub use transport::{Channel, Command, Transport, TransportError};
