//! The block cipher operations of SCP02 (triple DES) and SCP03 (AES).
//!
//! Every function takes keys as byte slices and builds the cipher for the
//! call, so that keys only live in the wiped buffers of their owners.

use aes::{Aes128, Aes192, Aes256};
#[cfg(any(test, feature = "demo"))]
use cipher::BlockCipherDecrypt;
use cipher::{Block, BlockCipherEncrypt, KeyInit};
use cmac::{Cmac, Mac};
use des::{Des, TdesEde2};
use zeroize::Zeroizing;

/// Pads `data` as ISO/IEC 9797-1 method 2 asks: `80`, then `00` up to a
/// multiple of `block`. A full block is added to aligned data.
pub(crate) fn pad80(data: &[u8], block: usize) -> Zeroizing<Vec<u8>> {
    let mut padded = Zeroizing::new(Vec::with_capacity(data.len() + block));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % block != 0 {
        padded.push(0x00);
    }
    padded
}

/// Removes method 2 padding, or returns `None` if there is none.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn unpad80(data: &[u8]) -> Option<&[u8]> {
    let end = data.iter().rposition(|&b| b != 0x00)?;
    (data[end] == 0x80).then(|| &data[..end])
}

/// Encrypts one block in place.
fn encrypt_block<C: BlockCipherEncrypt>(cipher: &C, block: &mut [u8]) {
    let mut buffer = Block::<C>::try_from(&*block).expect("one block");
    cipher.encrypt_block(&mut buffer);
    block.copy_from_slice(&buffer);
}

/// Decrypts one block in place.
#[cfg(any(test, feature = "demo"))]
fn decrypt_block<C: BlockCipherDecrypt + BlockCipherEncrypt>(cipher: &C, block: &mut [u8]) {
    let mut buffer = Block::<C>::try_from(&*block).expect("one block");
    cipher.decrypt_block(&mut buffer);
    block.copy_from_slice(&buffer);
}

/// CBC encryption of block-aligned `data` in place.
fn cbc_encrypt<C: BlockCipherEncrypt>(cipher: &C, iv: &[u8], data: &mut [u8]) {
    let size = iv.len();
    assert_eq!(data.len() % size, 0, "CBC data is block-aligned");
    let mut chain = Zeroizing::new(iv.to_vec());
    for block in data.chunks_mut(size) {
        block.iter_mut().zip(chain.iter()).for_each(|(b, c)| *b ^= c);
        encrypt_block(cipher, block);
        chain.copy_from_slice(block);
    }
}

/// CBC decryption of block-aligned `data` in place.
#[cfg(any(test, feature = "demo"))]
fn cbc_decrypt<C: BlockCipherDecrypt + BlockCipherEncrypt>(cipher: &C, iv: &[u8], data: &mut [u8]) {
    let size = iv.len();
    assert_eq!(data.len() % size, 0, "CBC data is block-aligned");
    let mut chain = Zeroizing::new(iv.to_vec());
    for block in data.chunks_mut(size) {
        let next = Zeroizing::new(block.to_vec());
        decrypt_block(cipher, block);
        block.iter_mut().zip(chain.iter()).for_each(|(b, c)| *b ^= c);
        chain.copy_from_slice(&next);
    }
}

fn tdes(key: &[u8]) -> TdesEde2 {
    TdesEde2::new_from_slice(key).expect("triple DES keys are 16 bytes")
}

/// Triple DES (two keys) CBC encryption of aligned data.
pub(crate) fn tdes_cbc_encrypt(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(data.to_vec());
    cbc_encrypt(&tdes(key), iv, &mut out);
    out
}

/// Triple DES (two keys) CBC decryption of aligned data.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn tdes_cbc_decrypt(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(data.to_vec());
    cbc_decrypt(&tdes(key), iv, &mut out);
    out
}

/// Triple DES (two keys) ECB encryption of aligned data.
pub(crate) fn tdes_ecb_encrypt(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let cipher = tdes(key);
    let mut out = Zeroizing::new(data.to_vec());
    out.chunks_mut(8).for_each(|block| encrypt_block(&cipher, block));
    out
}

/// Triple DES (two keys) ECB decryption of aligned data.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn tdes_ecb_decrypt(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let cipher = tdes(key);
    let mut out = Zeroizing::new(data.to_vec());
    out.chunks_mut(8).for_each(|block| decrypt_block(&cipher, block));
    out
}

/// Single DES ECB encryption of one block with the first half of `key`.
pub(crate) fn des_encrypt(key: &[u8], block: &[u8; 8]) -> [u8; 8] {
    let cipher = Des::new_from_slice(&key[..8]).expect("DES keys are 8 bytes");
    let mut out = *block;
    encrypt_block(&cipher, &mut out);
    out
}

/// The full triple DES CBC MAC of padded data with a zero ICV: the last
/// block of its encryption.
pub(crate) fn tdes_mac(key: &[u8], padded: &[u8]) -> [u8; 8] {
    let encrypted = tdes_cbc_encrypt(key, &[0; 8], padded);
    encrypted[encrypted.len() - 8..].try_into().expect("8 bytes")
}

/// The retail MAC of ISO/IEC 9797-1 algorithm 3 over padded data: single
/// DES CBC with the first half of `key`, triple DES on the last block.
pub(crate) fn retail_mac(key: &[u8], icv: &[u8; 8], padded: &[u8]) -> [u8; 8] {
    assert!(!padded.is_empty() && padded.len().is_multiple_of(8), "MAC data is padded");
    let single = Des::new_from_slice(&key[..8]).expect("DES keys are 8 bytes");
    let mut chain = *icv;
    let (first, last) = padded.split_last_chunk::<8>().expect("one block at least");
    for block in first.chunks(8) {
        chain.iter_mut().zip(block).for_each(|(c, b)| *c ^= b);
        encrypt_block(&single, &mut chain);
    }
    chain.iter_mut().zip(last).for_each(|(c, b)| *c ^= b);
    encrypt_block(&tdes(key), &mut chain);
    chain
}

/// An AES key of 16, 24 or 32 bytes.
enum Aes {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Self {
        match key.len() {
            16 => Self::A128(Aes128::new_from_slice(key).expect("16 bytes")),
            24 => Self::A192(Aes192::new_from_slice(key).expect("24 bytes")),
            32 => Self::A256(Aes256::new_from_slice(key).expect("32 bytes")),
            _ => panic!("AES keys are 16, 24 or 32 bytes"),
        }
    }
}

/// AES CBC encryption of aligned data.
pub(crate) fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(data.to_vec());
    match Aes::new(key) {
        Aes::A128(c) => cbc_encrypt(&c, iv, &mut out),
        Aes::A192(c) => cbc_encrypt(&c, iv, &mut out),
        Aes::A256(c) => cbc_encrypt(&c, iv, &mut out),
    }
    out
}

/// AES CBC decryption of aligned data.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(data.to_vec());
    match Aes::new(key) {
        Aes::A128(c) => cbc_decrypt(&c, iv, &mut out),
        Aes::A192(c) => cbc_decrypt(&c, iv, &mut out),
        Aes::A256(c) => cbc_decrypt(&c, iv, &mut out),
    }
    out
}

/// AES encryption of one block.
pub(crate) fn aes_encrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    match Aes::new(key) {
        Aes::A128(c) => encrypt_block(&c, &mut out),
        Aes::A192(c) => encrypt_block(&c, &mut out),
        Aes::A256(c) => encrypt_block(&c, &mut out),
    }
    out
}

/// AES-CMAC (NIST SP 800-38B) of `data`.
pub(crate) fn aes_cmac(key: &[u8], data: &[u8]) -> [u8; 16] {
    fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> [u8; 16] {
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("valid AES key");
        mac.update(data);
        mac.finalize().into_bytes().as_slice().try_into().expect("16 bytes")
    }
    match key.len() {
        16 => run::<Cmac<Aes128>>(key, data),
        24 => run::<Cmac<Aes192>>(key, data),
        32 => run::<Cmac<Aes256>>(key, data),
        _ => panic!("AES keys are 16, 24 or 32 bytes"),
    }
}

/// The SCP03 key derivation function (GlobalPlatform Amendment D, 4.1.5):
/// NIST SP 800-108 in counter mode with AES-CMAC, `bits` long.
pub(crate) fn scp03_kdf(key: &[u8], constant: u8, bits: u16, context: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = usize::from(bits / 8);
    let mut out = Zeroizing::new(Vec::with_capacity(length + 16));
    let mut counter = 1u8;
    while out.len() < length {
        let mut input = Zeroizing::new(vec![0u8; 11]);
        input.push(constant);
        input.push(0x00);
        input.extend_from_slice(&bits.to_be_bytes());
        input.push(counter);
        input.extend_from_slice(context);
        out.extend_from_slice(&aes_cmac(key, &input));
        counter += 1;
    }
    out.truncate(length);
    out
}

/// Compares two byte strings in time that does not depend on where they
/// differ.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn cmac_matches_rfc_4493() {
        let key = hex("2b7e1516 28aed2a6 abf71588 09cf4f3c");
        assert_eq!(aes_cmac(&key, &[]).to_vec(), hex("bb1d6929 e9593728 7fa37d12 9b756746"));
        let message = hex("6bc1bee2 2e409f96 e93d7e11 7393172a");
        assert_eq!(aes_cmac(&key, &message).to_vec(), hex("070a16b4 6b4d4144 f79bdd9d d04a287c"));
    }

    #[test]
    fn aes_matches_fips_197() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        assert_eq!(aes_encrypt(&key, &block).to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn des_matches_the_classic_example() {
        // The worked example of "The DES Algorithm Illustrated".
        let key = hex("133457799bbcdff1 0000000000000000");
        let block: [u8; 8] = hex("0123456789abcdef").try_into().unwrap();
        assert_eq!(des_encrypt(&key, &block).to_vec(), hex("85e813540f0ab405"));
    }

    #[test]
    fn two_key_triple_des_with_equal_halves_is_des() {
        let key = hex("133457799bbcdff1 133457799bbcdff1");
        let block = hex("0123456789abcdef");
        assert_eq!(tdes_ecb_encrypt(&key, &block).to_vec(), hex("85e813540f0ab405"));
        assert_eq!(tdes_ecb_decrypt(&key, &hex("85e813540f0ab405")).to_vec(), block);
    }

    #[test]
    fn retail_mac_with_equal_halves_is_a_des_cbc_mac() {
        let key = hex("133457799bbcdff1 133457799bbcdff1");
        let data = pad80(&hex("0123456789abcdef 0123"), 8);
        assert_eq!(retail_mac(&key, &[0; 8], &data), tdes_mac(&key, &data));
    }

    #[test]
    fn cbc_round_trips() {
        let key = hex("404142434445464748494a4b4c4d4e4f");
        let data = pad80(b"some command data", 16);
        let encrypted = aes_cbc_encrypt(&key, &[7; 16], &data);
        assert_ne!(*encrypted, *data);
        assert_eq!(*aes_cbc_decrypt(&key, &[7; 16], &encrypted), *data);
        let data = pad80(b"other data", 8);
        assert_eq!(*tdes_cbc_decrypt(&key, &[0; 8], &tdes_cbc_encrypt(&key, &[0; 8], &data)), *data);
    }

    #[test]
    fn pads_and_unpads() {
        assert_eq!(*pad80(&[1, 2], 8), [1, 2, 0x80, 0, 0, 0, 0, 0]);
        assert_eq!(pad80(&[0; 8], 8).len(), 16);
        assert_eq!(unpad80(&[1, 2, 0x80, 0, 0]), Some(&[1, 2][..]));
        assert_eq!(unpad80(&[1, 2, 0, 0]), None);
    }

    #[test]
    fn kdf_output_has_the_asked_length() {
        let key = [0x40; 16];
        assert_eq!(scp03_kdf(&key, 0x04, 128, &[0; 16]).len(), 16);
        assert_eq!(scp03_kdf(&key, 0x04, 256, &[0; 16]).len(), 32);
        assert_eq!(scp03_kdf(&key, 0x00, 64, &[0; 16]).len(), 8);
        // The first 16 bytes of a longer key are not the shorter key: L
        // is part of the input.
        assert_ne!(scp03_kdf(&key, 0x04, 256, &[0; 16])[..16], scp03_kdf(&key, 0x04, 128, &[0; 16])[..]);
    }

    #[test]
    fn compares_whole_strings() {
        assert!(same(&[1, 2, 3], &[1, 2, 3]));
        assert!(!same(&[1, 2, 3], &[1, 2, 4]));
        assert!(!same(&[1, 2], &[1, 2, 3]));
    }
}
