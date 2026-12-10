//! PINs, PIN tokens and the PIN/UV auth protocols (CTAP 2.1, section 6.5).

pub(crate) mod protocol;

use std::fmt;

use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub use protocol::PinProtocol;
pub(crate) use protocol::SharedSecret;

/// A PIN, normalized and checked, wiped from memory when dropped.
///
/// It has no `Clone` and no `Display`, and its `Debug` output hides it.
pub struct Pin(Zeroizing<String>);

impl Pin {
    /// The longest PIN CTAP accepts, in UTF-8 bytes.
    pub const MAX_BYTES: usize = 63;

    /// Normalizes `text` to Unicode NFC, as CTAP requires, and checks the
    /// limits every PIN must meet.
    ///
    /// The caller should wipe its own copy of `text` afterwards.
    pub fn new(text: &str) -> Result<Self, PinError> {
        // Refuse absurd input before allocating anything for it. NFC can
        // grow a string, so only cut off what cannot possibly fit.
        if text.len() > 4 * Self::MAX_BYTES {
            return Err(PinError::TooLong);
        }
        // Reserve enough room up front so that the buffer never reallocates
        // and leaves an unwiped copy behind.
        let mut normalized = Zeroizing::new(String::with_capacity(3 * text.len() + 4));
        normalized.extend(text.nfc());

        if normalized.is_empty() {
            return Err(PinError::Empty);
        }
        if normalized.contains('\0') {
            return Err(PinError::InvalidCharacter);
        }
        if normalized.len() > Self::MAX_BYTES {
            return Err(PinError::TooLong);
        }
        Ok(Self(normalized))
    }

    /// Checks that this PIN can be set as a new PIN on an authenticator
    /// whose minimum length is `min_code_points`.
    pub fn check_new(&self, min_code_points: usize) -> Result<(), PinError> {
        if self.0.chars().count() < min_code_points.max(4) {
            return Err(PinError::TooShort { min: min_code_points.max(4) });
        }
        Ok(())
    }

    /// The PIN padded with zeros to 64 bytes, as encrypted in `newPinEnc`.
    pub(crate) fn padded(&self) -> Zeroizing<[u8; 64]> {
        let mut padded = Zeroizing::new([0u8; 64]);
        padded[..self.0.len()].copy_from_slice(self.0.as_bytes());
        padded
    }

    /// `LEFT(SHA-256(pin), 16)`, as sent in `pinHashEnc`.
    pub(crate) fn hash(&self) -> Zeroizing<[u8; 16]> {
        let digest = Zeroizing::new(Sha256::digest(self.0.as_bytes()));
        let mut left = Zeroizing::new([0u8; 16]);
        left.copy_from_slice(&digest[..16]);
        left
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(<redacted>)")
    }
}

/// Why a PIN cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinError {
    /// Nothing was entered.
    #[error("the PIN is empty")]
    Empty,
    /// Shorter than the authenticator's minimum.
    #[error("the PIN must have at least {min} characters")]
    TooShort {
        /// The minimum, in code points.
        min: usize,
    },
    /// Longer than 63 bytes once encoded.
    #[error("the PIN is too long")]
    TooLong,
    /// Contains a character CTAP cannot carry.
    #[error("the PIN contains a character that is not allowed")]
    InvalidCharacter,
}

/// What a PIN token may be used for (CTAP 2.1, section 6.5.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Permissions(u8);

impl Permissions {
    /// `cm`: list, update and delete discoverable credentials.
    pub const CREDENTIAL_MANAGEMENT: Self = Self(0x04);
    /// `acfg`: change the authenticator's settings.
    pub const AUTHENTICATOR_CONFIG: Self = Self(0x20);

    /// The permission bits as sent to the authenticator.
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// A PIN/UV auth token, wiped from memory when dropped.
///
/// It is only valid as long as the authenticator says so: a card reset, a
/// new SELECT, a wrong PIN or a PIN change all invalidate it.
pub struct PinToken {
    protocol: PinProtocol,
    token: Zeroizing<Vec<u8>>,
    permissions: Permissions,
}

impl PinToken {
    pub(crate) fn new(protocol: PinProtocol, token: Zeroizing<Vec<u8>>, permissions: Permissions) -> Self {
        Self { protocol, token, permissions }
    }

    /// The protocol the token was obtained with.
    pub fn protocol(&self) -> PinProtocol {
        self.protocol
    }

    /// The permissions that were requested for this token.
    pub fn permissions(&self) -> Permissions {
        self.permissions
    }

    /// Computes `pinUvAuthParam` over `message`.
    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        self.protocol.authenticate(&self.token, message)
    }
}

impl fmt::Debug for PinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinToken")
            .field("protocol", &self.protocol)
            .field("permissions", &self.permissions)
            .finish_non_exhaustive()
    }
}

/// The retry counters reported by `getPINRetries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinRetries {
    /// Attempts left before the PIN is blocked for good.
    pub retries: u64,
    /// Whether the authenticator must be power-cycled before the next PIN
    /// attempt, after too many wrong PINs in a row.
    pub power_cycle_required: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_to_nfc() {
        // "é" as e + combining acute accent becomes the single code point.
        let pin = Pin::new("cle\u{301}1").unwrap();
        assert_eq!(pin.0.as_str(), "clé1");
    }

    #[test]
    fn enforces_limits() {
        assert_eq!(Pin::new("").unwrap_err(), PinError::Empty);
        assert_eq!(Pin::new(&"x".repeat(64)).unwrap_err(), PinError::TooLong);
        assert!(Pin::new(&"x".repeat(63)).is_ok());
        assert_eq!(Pin::new("12\u{0}34").unwrap_err(), PinError::InvalidCharacter);
    }

    #[test]
    fn new_pins_respect_the_minimum_length() {
        let pin = Pin::new("1234").unwrap();
        assert!(pin.check_new(4).is_ok());
        assert_eq!(pin.check_new(6).unwrap_err(), PinError::TooShort { min: 6 });
        // CTAP never allows fewer than 4 code points.
        assert_eq!(Pin::new("123").unwrap().check_new(1).unwrap_err(), PinError::TooShort { min: 4 });
        // Length is counted in code points, not bytes.
        assert!(Pin::new("éééé").unwrap().check_new(4).is_ok());
    }

    #[test]
    fn padding_fills_64_bytes_with_zeros() {
        let padded = Pin::new("clé").unwrap().padded();
        assert_eq!(&padded[..4], "clé".as_bytes());
        assert!(padded[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn hash_is_left_half_of_sha256() {
        let pin = Pin::new("1234").unwrap();
        let expected = Sha256::digest(b"1234");
        assert_eq!(&pin.hash()[..], &expected[..16]);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let pin = Pin::new("secret-pin").unwrap();
        assert!(!format!("{pin:?}").contains("secret"));
        let token = PinToken::new(
            PinProtocol::Two,
            Zeroizing::new(vec![0xab; 32]),
            Permissions::CREDENTIAL_MANAGEMENT,
        );
        let shown = format!("{token:?}");
        assert!(!shown.to_lowercase().contains("ab, ab") && !shown.contains("171"));
    }
}
