//! Errors of the CTAP layer.

use crate::pin::PinError;
use crate::status::Status;
use crate::transport::TransportError;

/// Everything that can go wrong while talking to an authenticator.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The link to the authenticator failed.
    #[error(transparent)]
    Transport(#[from] TransportError),

    /// The authenticator refused the request.
    #[error("the authenticator answered {0}")]
    Status(Status),

    /// The authenticator answered something this crate cannot interpret.
    #[error("malformed response from the authenticator: {0}")]
    Malformed(&'static str),

    /// The authenticator lacks a feature the request needs.
    #[error("the authenticator does not support {0}")]
    Unsupported(&'static str),

    /// The PIN was rejected before anything was sent.
    #[error(transparent)]
    Pin(#[from] PinError),

    /// The operating system could not provide random bytes.
    #[error("the system random number generator failed")]
    Random,
}

impl Error {
    /// The authenticator's status code, if it refused the request.
    pub fn status(&self) -> Option<Status> {
        match self {
            Self::Status(status) => Some(*status),
            _ => None,
        }
    }
}

/// Shorthand for results of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
