//! Read and change the PINs of the OpenPGP and PIV applications of a smart
//! card, over ISO 7816-4 APDUs.
//!
//! The crate covers what a key manager needs and nothing more: the attempts
//! left, changing a PIN and unblocking one. It never generates or imports
//! keys, never resets an application and never retries a PIN.
//!
//! Secrets live in buffers that are wiped when dropped, including the APDUs
//! that carry them, and never appear in `Debug` output or in logs. Log
//! records carry instruction bytes and status words only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod apdu;
mod error;
pub mod openpgp;
#[cfg(feature = "pcsc")]
mod pcsc_card;
pub mod piv;
mod secret;
#[cfg(any(test, feature = "demo"))]
#[doc(hidden)]
pub mod testing;

pub use apdu::{Card, Response};
pub use error::{Error, Result};
#[cfg(feature = "pcsc")]
pub use pcsc_card::PcscCard;
pub use secret::{Secret, SecretError};
