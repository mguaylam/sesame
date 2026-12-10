//! CTAP status codes (CTAP 2.1, section 8.2).

use std::fmt;

/// A non-zero status byte returned by an authenticator.
///
/// Only the codes a key manager has to react to get their own variant; every
/// other code is kept as [`Status::Other`] so that nothing is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// `CTAP1_ERR_INVALID_COMMAND`: the command is not supported.
    InvalidCommand,
    /// `CTAP1_ERR_INVALID_PARAMETER`
    InvalidParameter,
    /// `CTAP1_ERR_INVALID_LENGTH`
    InvalidLength,
    /// `CTAP2_ERR_INVALID_CBOR`
    InvalidCbor,
    /// `CTAP2_ERR_MISSING_PARAMETER`
    MissingParameter,
    /// `CTAP2_ERR_NO_CREDENTIALS`
    NoCredentials,
    /// `CTAP2_ERR_NOT_ALLOWED`
    NotAllowed,
    /// `CTAP2_ERR_PIN_INVALID`: wrong PIN; the retry counter went down.
    PinInvalid,
    /// `CTAP2_ERR_PIN_BLOCKED`: no retries left. Only a reset unblocks it.
    PinBlocked,
    /// `CTAP2_ERR_PIN_AUTH_INVALID`: the PIN token or its MAC was rejected,
    /// typically because the token is no longer valid.
    PinAuthInvalid,
    /// `CTAP2_ERR_PIN_AUTH_BLOCKED`: too many wrong PINs in a row; the
    /// authenticator must be power-cycled before the next attempt.
    PinAuthBlocked,
    /// `CTAP2_ERR_PIN_NOT_SET`
    PinNotSet,
    /// `CTAP2_ERR_PUAT_REQUIRED`: the command needs a PIN token.
    PinUvAuthTokenRequired,
    /// `CTAP2_ERR_PIN_POLICY_VIOLATION`: the new PIN breaks the
    /// authenticator's rules (length, complexity, reuse).
    PinPolicyViolation,
    /// `CTAP2_ERR_REQUEST_TOO_LARGE`
    RequestTooLarge,
    /// `CTAP2_ERR_INVALID_SUBCOMMAND`
    InvalidSubcommand,
    /// `CTAP2_ERR_UNAUTHORIZED_PERMISSION`
    UnauthorizedPermission,
    /// Any other non-zero code.
    Other(u8),
}

impl Status {
    /// Interprets a status byte. `0x00` (success) is not a `Status`.
    pub fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x00 => return None,
            0x01 => Self::InvalidCommand,
            0x02 => Self::InvalidParameter,
            0x03 => Self::InvalidLength,
            0x12 => Self::InvalidCbor,
            0x14 => Self::MissingParameter,
            0x2e => Self::NoCredentials,
            0x30 => Self::NotAllowed,
            0x31 => Self::PinInvalid,
            0x32 => Self::PinBlocked,
            0x33 => Self::PinAuthInvalid,
            0x34 => Self::PinAuthBlocked,
            0x35 => Self::PinNotSet,
            0x36 => Self::PinUvAuthTokenRequired,
            0x37 => Self::PinPolicyViolation,
            0x39 => Self::RequestTooLarge,
            0x3e => Self::InvalidSubcommand,
            0x40 => Self::UnauthorizedPermission,
            other => Self::Other(other),
        })
    }

    /// The status byte as sent by the authenticator.
    pub fn byte(self) -> u8 {
        match self {
            Self::InvalidCommand => 0x01,
            Self::InvalidParameter => 0x02,
            Self::InvalidLength => 0x03,
            Self::InvalidCbor => 0x12,
            Self::MissingParameter => 0x14,
            Self::NoCredentials => 0x2e,
            Self::NotAllowed => 0x30,
            Self::PinInvalid => 0x31,
            Self::PinBlocked => 0x32,
            Self::PinAuthInvalid => 0x33,
            Self::PinAuthBlocked => 0x34,
            Self::PinNotSet => 0x35,
            Self::PinUvAuthTokenRequired => 0x36,
            Self::PinPolicyViolation => 0x37,
            Self::RequestTooLarge => 0x39,
            Self::InvalidSubcommand => 0x3e,
            Self::UnauthorizedPermission => 0x40,
            Self::Other(byte) => byte,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidCommand => "CTAP1_ERR_INVALID_COMMAND",
            Self::InvalidParameter => "CTAP1_ERR_INVALID_PARAMETER",
            Self::InvalidLength => "CTAP1_ERR_INVALID_LENGTH",
            Self::InvalidCbor => "CTAP2_ERR_INVALID_CBOR",
            Self::MissingParameter => "CTAP2_ERR_MISSING_PARAMETER",
            Self::NoCredentials => "CTAP2_ERR_NO_CREDENTIALS",
            Self::NotAllowed => "CTAP2_ERR_NOT_ALLOWED",
            Self::PinInvalid => "CTAP2_ERR_PIN_INVALID",
            Self::PinBlocked => "CTAP2_ERR_PIN_BLOCKED",
            Self::PinAuthInvalid => "CTAP2_ERR_PIN_AUTH_INVALID",
            Self::PinAuthBlocked => "CTAP2_ERR_PIN_AUTH_BLOCKED",
            Self::PinNotSet => "CTAP2_ERR_PIN_NOT_SET",
            Self::PinUvAuthTokenRequired => "CTAP2_ERR_PUAT_REQUIRED",
            Self::PinPolicyViolation => "CTAP2_ERR_PIN_POLICY_VIOLATION",
            Self::RequestTooLarge => "CTAP2_ERR_REQUEST_TOO_LARGE",
            Self::InvalidSubcommand => "CTAP2_ERR_INVALID_SUBCOMMAND",
            Self::UnauthorizedPermission => "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
            Self::Other(byte) => return write!(f, "CTAP status 0x{byte:02x}"),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_round_trips() {
        for byte in 1..=u8::MAX {
            let status = Status::from_byte(byte).unwrap();
            assert_eq!(status.byte(), byte);
        }
    }

    #[test]
    fn success_is_not_a_status() {
        assert_eq!(Status::from_byte(0), None);
    }
}
