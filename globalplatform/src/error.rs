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
    /// The card has no key set with the version asked for.
    #[error("the card has no key set with this version")]
    KeyVersionNotFound,
    /// The card's cryptogram does not match the keys: they are not this
    /// card's. Nothing that counts as an attempt was sent.
    #[error("the card did not prove it knows these keys")]
    CardCryptogram,
    /// The card refused the keys at EXTERNAL AUTHENTICATE. This counts as
    /// a failed attempt on most cards.
    #[error("the card refused the keys")]
    KeysRefused,
    /// SCP03 only: the card took the MAC key, but refused the first
    /// encrypted command, so the encryption key (ENC) is wrong.
    #[error("the card refused data encrypted with this encryption key")]
    EncryptionKeyRefused,
    /// The card refuses any further authentication.
    #[error("the card no longer accepts authentication")]
    AuthenticationBlocked,
    /// The card uses a protocol or option this crate does not support.
    #[error("the card uses {0}, which is not supported")]
    UnsupportedProtocol(&'static str),
    /// The keys have the wrong length for the card's protocol.
    #[error("this card's keys are {expected} bytes long")]
    KeyLength {
        /// The length the protocol uses.
        expected: usize,
    },
    /// After PUT KEY, the card answered with other key check values than
    /// those of the keys sent: it may hold other keys.
    #[error("the card answered with other key check values")]
    KeyCheck,
    /// No random numbers could be drawn for the host challenge.
    #[error("no random numbers available")]
    Random,
}

/// Shorthand for results of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
