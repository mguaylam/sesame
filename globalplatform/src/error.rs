//! Errors of the GlobalPlatform layer.

/// Everything that can go wrong while talking to a security domain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The link to the card failed: removed, busy, no smart card service.
    #[error(transparent)]
    Card(#[from] iso7816::Error),
    /// No GlobalPlatform security domain answered.
    #[error("the card has no GlobalPlatform security domain")]
    NoSecurityDomain,
    /// An unexpected status word.
    #[error("the card answered with status word {0:04X}")]
    StatusWord(u16),
    /// A response that cannot be interpreted.
    #[error("malformed response from the card: {0}")]
    Malformed(&'static str),
}

/// Shorthand for results of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
