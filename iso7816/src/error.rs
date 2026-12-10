//! Errors of the smart card layer.

use crate::secret::SecretError;

/// Everything that can go wrong while talking to a card application.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The card went away.
    #[error("the card was removed")]
    Removed,
    /// Another application holds the card exclusively.
    #[error("another application is using the card")]
    Busy,
    /// The smart card service is not reachable.
    #[error("the smart card service is not available")]
    ServiceUnavailable,
    /// The card has no such application.
    #[error("the card has no such application")]
    NotPresent,
    /// The card refused the PIN. `retries` is the number of attempts left,
    /// if the card said.
    #[error("wrong PIN")]
    WrongPin {
        /// Attempts left.
        retries: Option<u8>,
    },
    /// The PIN is blocked.
    #[error("the PIN is blocked")]
    Blocked,
    /// The application uses a feature this crate does not support.
    #[error("the card uses {0}, which Sésame does not support")]
    Unsupported(&'static str),
    /// The secret was rejected before anything was sent.
    #[error(transparent)]
    Secret(#[from] SecretError),
    /// An unexpected status word.
    #[error("the card answered with status word {0:04X}")]
    StatusWord(u16),
    /// A response that cannot be interpreted.
    #[error("malformed response from the card: {0}")]
    Malformed(&'static str),
    /// Any other failure of the underlying library.
    #[error("{0}")]
    Other(String),
}

/// Shorthand for results of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
