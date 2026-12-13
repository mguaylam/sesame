//! The static keys of a secure channel key set.

use std::fmt;

use zeroize::Zeroizing;

/// The publicly known test key that many cards leave the factory with,
/// 40 41 … 4F, for all three keys. It must only ever be tried on a clear
/// request from the user: it is no secret, and a wrong attempt counts.
pub const TEST_KEY: [u8; 16] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];

/// The three static keys of a key set: encryption (ENC), MAC and data
/// encryption (DEK), wiped from memory when dropped.
///
/// They have no `Clone` and no `Display`, and their `Debug` output hides
/// them.
pub struct StaticKeys {
    pub(crate) enc: Zeroizing<Vec<u8>>,
    pub(crate) mac: Zeroizing<Vec<u8>>,
    pub(crate) dek: Zeroizing<Vec<u8>>,
    /// The key version number to ask for, or 0 for whichever set the card
    /// uses by default.
    pub(crate) version: u8,
}

impl StaticKeys {
    /// Builds a key set from three keys of the same length: 16, 24 or 32
    /// bytes.
    pub fn new(enc: &[u8], mac: &[u8], dek: &[u8]) -> Result<Self, KeyError> {
        for key in [enc, mac, dek] {
            if key.is_empty() {
                return Err(KeyError::Empty);
            }
            if !matches!(key.len(), 16 | 24 | 32) {
                return Err(KeyError::WrongLength);
            }
        }
        if enc.len() != mac.len() || mac.len() != dek.len() {
            return Err(KeyError::DifferentLengths);
        }
        Ok(Self {
            enc: Zeroizing::new(enc.to_vec()),
            mac: Zeroizing::new(mac.to_vec()),
            dek: Zeroizing::new(dek.to_vec()),
            version: 0,
        })
    }

    /// Builds a key set from three keys written in hexadecimal, as card
    /// sellers give them. Spaces and colons are ignored.
    pub fn from_hex(enc: &str, mac: &str, dek: &str) -> Result<Self, KeyError> {
        let (enc, mac, dek) = (decode_hex(enc)?, decode_hex(mac)?, decode_hex(dek)?);
        Self::new(&enc, &mac, &dek)
    }

    /// The same key set, asked for by its key version number.
    pub fn with_version(mut self, version: u8) -> Self {
        self.version = version;
        self
    }

    /// The key version number asked for, 0 for the default set.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The length of each key, in bytes.
    pub fn len(&self) -> usize {
        self.enc.len()
    }

    /// Always false: an empty key set cannot be built.
    pub fn is_empty(&self) -> bool {
        self.enc.is_empty()
    }

    /// Three new random keys of `length` bytes. For triple DES keys
    /// (`des`), each byte gets odd parity, as DES keys are meant to.
    pub fn random(length: usize, des: bool) -> Result<Self, crate::Error> {
        let key = || -> Result<Zeroizing<Vec<u8>>, crate::Error> {
            let mut key = Zeroizing::new(vec![0u8; length]);
            getrandom::fill(&mut key).map_err(|_| crate::Error::Random)?;
            if des {
                for byte in key.iter_mut() {
                    let high = *byte & 0xfe;
                    *byte = high | u8::from(high.count_ones() % 2 == 0);
                }
            }
            Ok(key)
        };
        Ok(Self { enc: key()?, mac: key()?, dek: key()?, version: 0 })
    }

    /// The three keys in hexadecimal, ENC, MAC then DEK, to show the user
    /// once.
    pub fn to_hex(&self) -> [Zeroizing<String>; 3] {
        let hex = |key: &[u8]| Zeroizing::new(key.iter().map(|b| format!("{b:02X}")).collect::<String>());
        [hex(&self.enc), hex(&self.mac), hex(&self.dek)]
    }

    /// Whether `text` is this set's DEK, written as [`StaticKeys::from_hex`]
    /// reads it.
    pub fn dek_matches(&self, text: &str) -> bool {
        decode_hex(text).is_ok_and(|dek| crate::crypto::same(&dek, &self.dek))
    }

    /// Whether this is the publicly known test key set.
    pub fn is_test_key(&self) -> bool {
        [&self.enc, &self.mac, &self.dek].iter().all(|key| key.as_slice() == TEST_KEY)
    }
}

impl fmt::Debug for StaticKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StaticKeys(<redacted>, {} bytes, version {:02X})", self.len(), self.version)
    }
}

/// Why keys cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// A key was not entered.
    #[error("a key is missing")]
    Empty,
    /// A character other than a hexadecimal digit.
    #[error("keys are written with the digits 0 to 9 and the letters A to F")]
    NotHex,
    /// Not 16, 24 or 32 bytes (32, 48 or 64 digits).
    #[error("each key has 32, 48 or 64 digits")]
    WrongLength,
    /// The three keys have different lengths.
    #[error("the three keys have the same length")]
    DifferentLengths,
}

/// Decodes hexadecimal text, ignoring spaces and colons.
fn decode_hex(text: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let digits: Zeroizing<Vec<u8>> =
        Zeroizing::new(text.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b':').collect());
    if digits.is_empty() {
        return Err(KeyError::Empty);
    }
    if !digits.len().is_multiple_of(2) {
        return Err(if digits.iter().all(u8::is_ascii_hexdigit) { KeyError::WrongLength } else { KeyError::NotHex });
    }
    let mut out = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.chunks(2) {
        let value = |d: u8| (d as char).to_digit(16).ok_or(KeyError::NotHex);
        out.push((value(pair[0])? * 16 + value(pair[1])?) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_random_keys() {
        let a = StaticKeys::random(16, false).unwrap();
        let b = StaticKeys::random(16, false).unwrap();
        assert_ne!(a.to_hex()[0], b.to_hex()[0]);
        assert_ne!(a.to_hex()[0], a.to_hex()[1]);
        let des = StaticKeys::random(16, true).unwrap();
        assert!(des.enc.iter().chain(des.mac.iter()).chain(des.dek.iter()).all(|b| b.count_ones() % 2 == 1));
        let dek = des.to_hex()[2].clone();
        assert!(des.dek_matches(&dek.to_lowercase()));
        assert!(!des.dek_matches(&des.to_hex()[0]));
        assert!(!des.dek_matches("not hex"));
    }

    #[test]
    fn reads_keys_as_sellers_write_them() {
        let keys = StaticKeys::from_hex(
            "40 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F",
            "404142434445464748494a4b4c4d4e4f",
            "40:41:42:43:44:45:46:47:48:49:4A:4B:4C:4D:4E:4F",
        )
        .unwrap();
        assert_eq!(keys.len(), 16);
        assert!(keys.is_test_key());
        assert!(!StaticKeys::new(&[1; 16], &TEST_KEY, &TEST_KEY).unwrap().is_test_key());
    }

    #[test]
    fn refuses_bad_keys_before_anything_is_sent() {
        let good = "404142434445464748494a4b4c4d4e4f";
        assert_eq!(StaticKeys::from_hex("", good, good).unwrap_err(), KeyError::Empty);
        assert_eq!(StaticKeys::from_hex("4g4142434445464748494a4b4c4d4e4f", good, good).unwrap_err(), KeyError::NotHex);
        assert_eq!(StaticKeys::from_hex("404142", good, good).unwrap_err(), KeyError::WrongLength);
        assert_eq!(StaticKeys::from_hex("40414", good, good).unwrap_err(), KeyError::WrongLength);
        let long = "404142434445464748494a4b4c4d4e4f4041424344454647";
        assert_eq!(StaticKeys::from_hex(long, good, good).unwrap_err(), KeyError::DifferentLengths);
        assert_eq!(StaticKeys::from_hex(long, long, long).unwrap().len(), 24);
    }

    #[test]
    fn debug_hides_the_keys() {
        let keys = StaticKeys::new(&TEST_KEY, &TEST_KEY, &TEST_KEY).unwrap().with_version(0x30);
        let shown = format!("{keys:?}");
        assert!(!shown.contains("40, 41") && !shown.contains("4041"));
        assert!(shown.contains("version 30"));
    }
}
