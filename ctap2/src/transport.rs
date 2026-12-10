//! The boundary between CTAP messages and the wire that carries them.

use std::fmt;

/// The CTAP commands this crate sends (CTAP 2.1, section 6).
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
}

impl Command {
    /// The command byte that starts a CTAP request.
    pub fn byte(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::GetInfo => "authenticatorGetInfo",
            Self::ClientPin => "authenticatorClientPIN",
            Self::CredentialManagement => "authenticatorCredentialManagement",
            Self::CredentialManagementPreview => "authenticatorCredentialManagement (preview)",
        };
        f.write_str(name)
    }
}

/// Carries one CTAP request to an authenticator and brings back its reply.
///
/// Implementations exist per physical link: PC/SC (ISO 7816-4 APDUs) first,
/// USB HID later, and a replaying transport for tests.
pub trait Transport {
    /// The error type of the underlying link.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Sends `command` with its CBOR `payload` and returns the raw reply:
    /// the CTAP status byte followed by the CBOR response, if any.
    ///
    /// Implementations must not log `payload` or the reply: both can carry
    /// PIN-protocol material.
    fn transact(&mut self, command: Command, payload: &[u8]) -> Result<Vec<u8>, Self::Error>;
}
