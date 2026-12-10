//! PIN/UV auth protocols one and two (CTAP 2.1, sections 6.5.6 and 6.5.7).

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ciborium::Value;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use p256::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{self, Fields, ValueExt};
use crate::error::{Error, Result};

/// A PIN/UV auth protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinProtocol {
    /// Protocol one: SHA-256 KDF, AES-256-CBC with a zero IV, 16-byte MACs.
    One,
    /// Protocol two: HKDF-SHA-256, random IVs, 32-byte MACs.
    Two,
}

/// The secret shared with the authenticator after key agreement.
pub(crate) struct SharedSecret {
    protocol: PinProtocol,
    /// Protocol one: 32 bytes used for both keys.
    /// Protocol two: the 32-byte HMAC key followed by the 32-byte AES key.
    bytes: Zeroizing<Vec<u8>>,
}

impl SharedSecret {
    fn hmac_key(&self) -> &[u8] {
        &self.bytes[..32]
    }

    fn aes_key(&self) -> &[u8] {
        match self.protocol {
            PinProtocol::One => &self.bytes[..32],
            PinProtocol::Two => &self.bytes[32..],
        }
    }

    /// Encrypts `plaintext`, whose length must be a multiple of 16.
    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let iv = match self.protocol {
            PinProtocol::One => [0u8; 16],
            PinProtocol::Two => {
                let mut iv = [0u8; 16];
                getrandom::fill(&mut iv).map_err(|_| Error::Random)?;
                iv
            }
        };
        Ok(self.encrypt_with_iv(plaintext, iv))
    }

    fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; 16]) -> Vec<u8> {
        assert_eq!(plaintext.len() % 16, 0, "PIN protocol plaintexts are block-aligned");
        let mut buffer = plaintext.to_vec();
        cbc::Encryptor::<Aes256>::new_from_slices(self.aes_key(), &iv)
            .expect("key and IV have the right sizes")
            .encrypt_padded::<NoPadding>(&mut buffer, plaintext.len())
            .expect("block-aligned input needs no padding");
        match self.protocol {
            PinProtocol::One => buffer,
            PinProtocol::Two => [iv.as_slice(), &buffer].concat(),
        }
    }

    /// Decrypts `ciphertext` received from the authenticator.
    pub(crate) fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (iv, body) = match self.protocol {
            PinProtocol::One => ([0u8; 16], ciphertext),
            PinProtocol::Two => {
                let (iv, body) = ciphertext
                    .split_first_chunk::<16>()
                    .ok_or(Error::Malformed("encrypted data shorter than an IV"))?;
                (*iv, body)
            }
        };
        if body.is_empty() || body.len() % 16 != 0 {
            return Err(Error::Malformed("encrypted data is not block-aligned"));
        }
        let mut buffer = Zeroizing::new(body.to_vec());
        cbc::Decryptor::<Aes256>::new_from_slices(self.aes_key(), &iv)
            .expect("key and IV have the right sizes")
            .decrypt_padded::<NoPadding>(&mut buffer)
            .map_err(|_| Error::Malformed("encrypted data could not be decrypted"))?;
        Ok(buffer)
    }

    /// Computes the MAC of `message` with the shared secret's HMAC key.
    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        self.protocol.authenticate(self.hmac_key(), message)
    }
}

impl PinProtocol {
    /// The protocol number sent as `pinUvAuthProtocol`.
    pub fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// Generates an ephemeral key, agrees on a shared secret with the
    /// authenticator's `peer` key and returns our public key as a COSE key.
    pub(crate) fn encapsulate(self, peer: &Value) -> Result<(Value, SharedSecret)> {
        let secret = EphemeralSecret::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| Error::Random)?;
        self.encapsulate_with(&secret, peer)
    }

    fn encapsulate_with(self, secret: &EphemeralSecret, peer: &Value) -> Result<(Value, SharedSecret)> {
        let peer = cose_to_public_key(peer)?;
        let z = secret.diffie_hellman(&peer);
        let shared = self.kdf(z.raw_secret_bytes());
        Ok((public_key_to_cose(&secret.public_key()), shared))
    }

    fn kdf(self, z: &[u8]) -> SharedSecret {
        let bytes = match self {
            Self::One => Zeroizing::new(Sha256::digest(z).to_vec()),
            Self::Two => {
                let hkdf = Hkdf::<Sha256>::new(Some(&[0u8; 32]), z);
                let mut okm = Zeroizing::new(vec![0u8; 64]);
                hkdf.expand(b"CTAP2 HMAC key", &mut okm[..32]).expect("32 bytes is a valid length");
                hkdf.expand(b"CTAP2 AES key", &mut okm[32..]).expect("32 bytes is a valid length");
                okm
            }
        };
        SharedSecret { protocol: self, bytes }
    }

    /// HMAC-SHA-256 of `message` under `key`, cut to 16 bytes for protocol
    /// one.
    pub(crate) fn authenticate(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        let tag = mac.finalize().into_bytes();
        match self {
            Self::One => tag[..16].to_vec(),
            Self::Two => tag.to_vec(),
        }
    }
}

/// COSE key parameters (RFC 9053) used by CTAP key agreement.
const COSE_KTY: i64 = 1;
const COSE_ALG: i64 = 3;
const COSE_EC2_CRV: i64 = -1;
const COSE_EC2_X: i64 = -2;
const COSE_EC2_Y: i64 = -3;
const KTY_EC2: i64 = 2;
const CRV_P256: i64 = 1;
const ALG_ECDH_ES_HKDF_256: i64 = -25;

fn cose_to_public_key(value: &Value) -> Result<PublicKey> {
    let fields = Fields::of(value)?;
    let coordinate = |key| {
        fields
            .get(key)
            .and_then(Value::as_bytes)
            .filter(|b| b.len() == 32)
            .ok_or(Error::Malformed("key agreement key without P-256 coordinates"))
    };
    if fields.get(COSE_KTY).and_then(Value::sint) != Some(KTY_EC2)
        || fields.get(COSE_EC2_CRV).and_then(Value::sint) != Some(CRV_P256)
    {
        return Err(Error::Malformed("key agreement key is not a P-256 key"));
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(coordinate(COSE_EC2_X)?);
    sec1.extend_from_slice(coordinate(COSE_EC2_Y)?);
    PublicKey::from_sec1_bytes(&sec1).map_err(|_| Error::Malformed("key agreement key is not on the curve"))
}

fn public_key_to_cose(key: &PublicKey) -> Value {
    let sec1 = key.to_sec1_bytes();
    debug_assert_eq!(sec1.len(), 65, "uncompressed SEC1 point");
    cbor::map(vec![
        (COSE_KTY, cbor::int(KTY_EC2)),
        (COSE_ALG, cbor::int(ALG_ECDH_ES_HKDF_256)),
        (COSE_EC2_CRV, cbor::int(CRV_P256)),
        (COSE_EC2_X, cbor::bytes(&sec1[1..33])),
        (COSE_EC2_Y, cbor::bytes(&sec1[33..65])),
    ])
}

/// The authenticator's side of the PIN protocols, for the in-memory
/// authenticator of the tests and the demo mode.
#[cfg(any(test, feature = "demo"))]
pub(crate) mod authenticator_side {
    use super::*;

    /// Plays the authenticator's side of key agreement, written from the
    /// specification independently of the platform code above.
    pub(crate) struct AuthenticatorSide {
        secret: p256::SecretKey,
    }

    impl AuthenticatorSide {
        pub(crate) fn new(seed: u8) -> Self {
            let mut bytes = [seed; 32];
            bytes[0] = 0x01;
            Self { secret: p256::SecretKey::from_slice(&bytes).unwrap() }
        }

        pub(crate) fn cose_key(&self) -> Value {
            public_key_to_cose(&self.secret.public_key())
        }

        /// Derives the shared secret from the platform's COSE key.
        pub(crate) fn shared(&self, protocol: PinProtocol, platform: &Value) -> Vec<u8> {
            let platform = cose_to_public_key(platform).unwrap();
            let z = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), platform.as_affine());
            let z = z.raw_secret_bytes();
            match protocol {
                PinProtocol::One => Sha256::digest(z).to_vec(),
                PinProtocol::Two => {
                    let hkdf = Hkdf::<Sha256>::new(Some(&[0u8; 32]), z);
                    let mut okm = vec![0u8; 64];
                    hkdf.expand(b"CTAP2 HMAC key", &mut okm[..32]).unwrap();
                    hkdf.expand(b"CTAP2 AES key", &mut okm[32..]).unwrap();
                    okm
                }
            }
        }

        pub(crate) fn decrypt(protocol: PinProtocol, shared: &[u8], data: &[u8]) -> Vec<u8> {
            let (key, iv, body) = match protocol {
                PinProtocol::One => (&shared[..32], [0u8; 16], data),
                PinProtocol::Two => (&shared[32..], data[..16].try_into().unwrap(), &data[16..]),
            };
            let mut buffer = body.to_vec();
            cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
                .unwrap()
                .decrypt_padded::<NoPadding>(&mut buffer)
                .unwrap();
            buffer
        }

        pub(crate) fn encrypt(protocol: PinProtocol, shared: &[u8], data: &[u8]) -> Vec<u8> {
            let (key, iv) = match protocol {
                PinProtocol::One => (&shared[..32], [0u8; 16]),
                PinProtocol::Two => (&shared[32..], [0x5a; 16]),
            };
            let mut buffer = data.to_vec();
            cbc::Encryptor::<Aes256>::new_from_slices(key, &iv)
                .unwrap()
                .encrypt_padded::<NoPadding>(&mut buffer, data.len())
                .unwrap();
            match protocol {
                PinProtocol::One => buffer,
                PinProtocol::Two => [iv.as_slice(), &buffer].concat(),
            }
        }

        pub(crate) fn mac(protocol: PinProtocol, key: &[u8], message: &[u8]) -> Vec<u8> {
            let key = match protocol {
                PinProtocol::One => key,
                PinProtocol::Two => &key[..32],
            };
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
            mac.update(message);
            let tag = mac.finalize().into_bytes();
            match protocol {
                PinProtocol::One => tag[..16].to_vec(),
                PinProtocol::Two => tag.to_vec(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::authenticator_side::AuthenticatorSide;

    fn fixed_platform_secret() -> EphemeralSecret {
        EphemeralSecret::try_generate_from_rng(&mut getrandom::SysRng).unwrap()
    }

    #[test]
    fn both_sides_agree_on_the_secret() {
        let authenticator = AuthenticatorSide::new(0x42);
        for protocol in [PinProtocol::One, PinProtocol::Two] {
            let (platform_key, shared) = protocol
                .encapsulate_with(&fixed_platform_secret(), &authenticator.cose_key())
                .unwrap();
            assert_eq!(*shared.bytes, authenticator.shared(protocol, &platform_key));
        }
    }

    #[test]
    fn encryption_round_trips_with_the_other_side() {
        let authenticator = AuthenticatorSide::new(0x07);
        for protocol in [PinProtocol::One, PinProtocol::Two] {
            let (platform_key, shared) = protocol
                .encapsulate_with(&fixed_platform_secret(), &authenticator.cose_key())
                .unwrap();
            let other = authenticator.shared(protocol, &platform_key);

            let message = [0x33u8; 32];
            let sent = shared.encrypt(&message).unwrap();
            assert_eq!(AuthenticatorSide::decrypt(protocol, &other, &sent), message);

            let received = AuthenticatorSide::encrypt(protocol, &other, &message);
            assert_eq!(*shared.decrypt(&received).unwrap(), message);

            assert_eq!(shared.authenticate(b"hello"), AuthenticatorSide::mac(protocol, &other, b"hello"));
        }
    }

    #[test]
    fn protocol_two_uses_a_fresh_iv() {
        let shared = PinProtocol::Two.kdf(&[9u8; 32]);
        let a = shared.encrypt(&[0u8; 16]).unwrap();
        let b = shared.encrypt(&[0u8; 16]).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a[..16], b[..16]);
    }

    #[test]
    fn mac_lengths_follow_the_protocol() {
        assert_eq!(PinProtocol::One.authenticate(&[1; 32], b"m").len(), 16);
        assert_eq!(PinProtocol::Two.authenticate(&[1; 32], b"m").len(), 32);
    }

    #[test]
    fn rejects_keys_off_the_curve() {
        let mut key = AuthenticatorSide::new(3).cose_key();
        if let Value::Map(entries) = &mut key {
            entries[4].1 = Value::Bytes(vec![0x01; 32]);
        }
        assert!(cose_to_public_key(&key).is_err());
    }
}
