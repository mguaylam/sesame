//! The boundary between CTAP messages and the link that carries them.

use std::fmt;

use crate::error::Error;

/// The CTAP commands this crate sends (CTAP 2.1, section 6).
///
/// There is deliberately no `authenticatorReset` or `authenticatorConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Command {
    /// `authenticatorGetInfo`
    GetInfo = 0x04,
    /// `authenticatorClientPIN`
    ClientPin = 0x06,
    /// `authenticatorCredentialManagement`
    CredentialManagement = 0x0a,
    /// `authenticatorCredentialManagement` as defined by the CTAP 2.1
    /// pre-release, for authenticators that only advertise
    /// `credentialMgmtPreview`.
    CredentialManagementPreview = 0x41,
    /// `authenticatorConfig`
    AuthenticatorConfig = 0x0d,
}

impl Command {
    /// The command byte that starts a CTAP request.
    pub fn byte(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GetInfo => "authenticatorGetInfo",
            Self::ClientPin => "authenticatorClientPIN",
            Self::CredentialManagement => "authenticatorCredentialManagement",
            Self::CredentialManagementPreview => "authenticatorCredentialManagement (preview)",
            Self::AuthenticatorConfig => "authenticatorConfig",
        })
    }
}

/// A link to an authenticator.
pub trait Transport {
    /// Runs `work` while no other application can talk to the
    /// authenticator. Commands that belong together, such as the steps of
    /// an enumeration, must run in one call.
    fn exclusive(&mut self, work: &mut dyn FnMut(&mut dyn Channel) -> Result<(), Error>) -> Result<(), Error>;
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exclusive(&mut self, work: &mut dyn FnMut(&mut dyn Channel) -> Result<(), Error>) -> Result<(), Error> {
        (**self).exclusive(work)
    }
}

/// Exclusive access to an authenticator, inside [`Transport::exclusive`].
pub trait Channel {
    /// Sends `command` with its CBOR `payload` and returns the raw reply:
    /// the CTAP status byte followed by the CBOR response, if any.
    ///
    /// Implementations must not log `payload` or the reply: both can carry
    /// PIN protocol material.
    fn transact(&mut self, command: Command, payload: &[u8]) -> Result<Vec<u8>, TransportError>;
}

/// Why the link to an authenticator failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The card or key went away.
    #[error("the security key was removed")]
    Removed,
    /// Another application holds the card exclusively.
    #[error("another application is using the security key")]
    Busy,
    /// The smart card service (pcscd) is not running or not reachable.
    #[error("the smart card service is not available")]
    ServiceUnavailable,
    /// The card answered but has no FIDO applet.
    #[error("this card has no FIDO applet")]
    NotFido,
    /// The card answered with an unexpected ISO 7816 status word.
    #[error("the card answered with status word {0:04X}")]
    StatusWord(u16),
    /// The response could not be framed.
    #[error("the security key sent a malformed frame")]
    Malformed,
    /// Any other failure of the underlying library.
    #[error("{0}")]
    Other(String),
}
