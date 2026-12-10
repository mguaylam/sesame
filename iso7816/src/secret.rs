//! PINs, PUKs and other secrets typed by people.

use std::fmt;

use zeroize::Zeroizing;

/// A PIN or other secret, as the UTF-8 bytes that were typed, wiped from
/// memory when dropped.
///
/// Unlike FIDO, OpenPGP and PIV send PINs as they were typed, without
/// Unicode normalization; GnuPG does the same, so a PIN set with GnuPG
/// keeps working here. It has no `Clone` and no `Display`, and its `Debug`
/// output hides it.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Wraps the bytes of `text`. The caller should wipe its own copy.
    pub fn new(text: &str) -> Result<Self, SecretError> {
        if text.is_empty() {
            return Err(SecretError::Empty);
        }
        if text.len() > 127 {
            return Err(SecretError::TooLong { max: 127 });
        }
        Ok(Self(Zeroizing::new(text.as_bytes().to_vec())))
    }

    /// The bytes sent to the card.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The length in bytes, which is what cards count.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: an empty secret cannot be built.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks the length of a new secret.
    pub(crate) fn check_length(&self, min: usize, max: usize) -> Result<(), SecretError> {
        match self.len() {
            n if n < min => Err(SecretError::TooShort { min }),
            n if n > max => Err(SecretError::TooLong { max }),
            _ => Ok(()),
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Why a secret cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// Nothing was entered.
    #[error("nothing was entered")]
    Empty,
    /// Too short for this kind of secret.
    #[error("at least {min} characters are needed")]
    TooShort {
        /// The minimum, in bytes.
        min: usize,
    },
    /// Too long for this kind of secret.
    #[error("at most {max} characters are allowed")]
    TooLong {
        /// The maximum, in bytes.
        max: usize,
    },
    /// A character the application cannot take.
    #[error("a character is not allowed")]
    InvalidCharacter,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_bytes_as_typed() {
        // No normalization: e + combining accent stays three bytes.
        assert_eq!(Secret::new("e\u{301}").unwrap().bytes(), "e\u{301}".as_bytes());
        assert_eq!(Secret::new("").unwrap_err(), SecretError::Empty);
        assert_eq!(Secret::new(&"1".repeat(128)).unwrap_err(), SecretError::TooLong { max: 127 });
    }

    #[test]
    fn checks_lengths_in_bytes() {
        let secret = Secret::new("éééé").unwrap();
        assert_eq!(secret.len(), 8);
        assert!(secret.check_length(8, 127).is_ok());
        assert_eq!(Secret::new("12345").unwrap().check_length(6, 127).unwrap_err(), SecretError::TooShort { min: 6 });
    }

    #[test]
    fn debug_hides_the_secret() {
        assert!(!format!("{:?}", Secret::new("hunter22").unwrap()).contains("hunter"));
    }
}
