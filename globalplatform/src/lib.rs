//! Read and manage the applets of a Java Card through its GlobalPlatform
//! Issuer Security Domain (GlobalPlatform Card Specification 2.3.1).
//!
//! The crate talks to a card through [`iso7816::Card`], inside one
//! transaction per call, and has no GTK dependency.
//!
//! What a card reports varies a lot. Each piece of information is a
//! [`Reported`] value, which says whether the card gave it, refused it
//! until authenticated, or does not give it at all: callers show that
//! instead of guessing.
//!
//! Log records carry the class, instruction and status words only, never
//! the data of a command or a response.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod apdu;
pub mod cap;
pub mod compat;
mod crypto;
mod error;
pub mod info;
pub mod install;
pub mod key_change;
pub mod keys;
pub mod registry;
pub mod scp;
#[cfg(any(test, feature = "demo"))]
#[doc(hidden)]
pub mod testing;
mod tlv;
mod zip;

pub use cap::{CapError, CapFile};
pub use error::{Error, Result};
pub use info::{CardInfo, Reported, read_info};
pub use keys::{KeyError, StaticKeys};
pub use registry::{AdminView, read_admin};
pub use scp::{Protocol, Session};
