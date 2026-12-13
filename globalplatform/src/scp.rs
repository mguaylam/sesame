//! Secure channels: SCP02 (GlobalPlatform 2.3.1, annex E) and SCP03
//! (Amendment D).
//!
//! Opening a channel is one authentication attempt, and nothing here
//! ever makes a second one. The card proves it knows the keys first: if
//! its cryptogram does not match, EXTERNAL AUTHENTICATE is never sent.
//! Every command of an open channel carries a MAC, and its data is
//! encrypted (security level C-MAC and C-DECRYPTION).
//!
//! The card's cryptogram does not check every key. SCP02 computes it with
//! the encryption key only, so a wrong MAC key still fails at EXTERNAL
//! AUTHENTICATE, which counts as an attempt; SCP03 computes it with the
//! MAC key, so a wrong encryption key only shows on the first encrypted
//! command. The data encryption key (DEK) is never checked by opening a
//! channel at all.

use iso7816::{Card, Response};
use zeroize::Zeroizing;

use crate::apdu::{self, CLA_GP, Command, SW_OK, SW_REFERENCE_NOT_FOUND, SW_SECURITY_STATUS_NOT_SATISFIED};
use crate::crypto;
use crate::error::{Error, Result};
use crate::info::select_isd;
use crate::keys::StaticKeys;

const INS_INITIALIZE_UPDATE: u8 = 0x50;
const INS_EXTERNAL_AUTHENTICATE: u8 = 0x82;
/// C-MAC and C-DECRYPTION.
const SECURITY_LEVEL: u8 = 0x03;
const SW_AUTHENTICATION_FAILED: u16 = 0x6300;
const SW_AUTHENTICATION_BLOCKED: u16 = 0x6983;

/// The `i` parameter assumed for SCP02 when the card does not announce
/// one: three keys, explicit initiation, C-MAC on the modified APDU,
/// ICV encryption. It is what nearly every SCP02 card uses.
pub const SCP02_DEFAULT_I: u8 = 0x15;

/// A secure channel protocol, with the options the card uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// SCP02, triple DES.
    Scp02 {
        /// The implementation options.
        i: u8,
    },
    /// SCP03, AES.
    Scp03 {
        /// The implementation options.
        i: u8,
    },
}

impl Protocol {
    /// "SCP02" or "SCP03".
    pub fn name(self) -> &'static str {
        match self {
            Self::Scp02 { .. } => "SCP02",
            Self::Scp03 { .. } => "SCP03",
        }
    }
}

enum State {
    Scp02 {
        enc: Zeroizing<Vec<u8>>,
        mac: Zeroizing<Vec<u8>>,
        dek: Zeroizing<Vec<u8>>,
        icv_encryption: bool,
        /// The C-MAC of the last command, the ICV of the next.
        last_mac: [u8; 8],
    },
    Scp03 {
        enc: Zeroizing<Vec<u8>>,
        mac: Zeroizing<Vec<u8>>,
        /// The static DEK, which SCP03 uses as it is.
        dek: Zeroizing<Vec<u8>>,
        /// The MAC chaining value.
        chain: [u8; 16],
        /// The encryption counter.
        counter: u128,
    },
}

/// An open secure channel, inside the transaction it was opened in.
pub struct Session<'c> {
    card: &'c mut dyn Card,
    protocol: Protocol,
    key_version: u8,
    state: State,
    /// Whether the card accepted encrypted data in this channel, which
    /// proves the encryption key.
    decrypted: bool,
    /// The AID of the security domain the channel is open with.
    isd: Vec<u8>,
}

/// Opens a secure channel with `keys` on the Issuer Security Domain.
///
/// `scp02_i` is the `i` parameter the card announces for SCP02, if it
/// does; otherwise [`SCP02_DEFAULT_I`] is assumed. SCP03 cards give theirs
/// in their answer to INITIALIZE UPDATE.
///
/// This is one authentication attempt, never more. A card whose
/// cryptogram does not match fails with [`Error::CardCryptogram`] before
/// anything that counts as an attempt is sent (whether a card counts
/// INITIALIZE UPDATE is up to the card; GlobalPlatform does not).
pub fn open<'c>(card: &'c mut dyn Card, keys: &StaticKeys, scp02_i: Option<u8>) -> Result<Session<'c>> {
    let mut host_challenge = [0u8; 8];
    getrandom::fill(&mut host_challenge).map_err(|_| Error::Random)?;
    open_with_challenge(card, keys, scp02_i, host_challenge)
}

pub(crate) fn open_with_challenge<'c>(
    card: &'c mut dyn Card,
    keys: &StaticKeys,
    scp02_i: Option<u8>,
    host_challenge: [u8; 8],
) -> Result<Session<'c>> {
    let (isd, _) = select_isd(card)?;
    let command = Command::new(CLA_GP, INS_INITIALIZE_UPDATE, keys.version, 0x00, &host_challenge, true);
    let response = apdu::transmit(card, &command)?;
    match response.sw {
        SW_OK => {}
        SW_REFERENCE_NOT_FOUND => return Err(Error::KeyVersionNotFound),
        SW_AUTHENTICATION_BLOCKED => return Err(Error::AuthenticationBlocked),
        sw => return Err(Error::StatusWord(sw)),
    }
    let data = &response.data;
    let (&key_version, &scp) = match (data.get(10), data.get(11)) {
        (Some(version), Some(scp)) => (version, scp),
        _ => return Err(Error::Malformed("short answer to INITIALIZE UPDATE")),
    };
    let mut session = match scp {
        0x02 => scp02(card, keys, scp02_i.unwrap_or(SCP02_DEFAULT_I), host_challenge, data)?,
        0x03 => scp03(card, keys, host_challenge, data)?,
        _ => return Err(Error::UnsupportedProtocol("a secure channel protocol other than SCP02 and SCP03")),
    };
    session.key_version = key_version;
    session.isd = isd;
    Ok(session)
}

fn scp02<'c>(card: &'c mut dyn Card, keys: &StaticKeys, i: u8, host_challenge: [u8; 8], data: &[u8]) -> Result<Session<'c>> {
    // Three keys, C-MAC on the modified APDU, explicit initiation, zero
    // ICV: the options of nearly every SCP02 card. ICV encryption (b5),
    // R-MAC (b6) and pseudo-random challenges (b7) change nothing here.
    if i & 0x0f != 0x05 {
        return Err(Error::UnsupportedProtocol("SCP02 options other than explicit initiation with three keys"));
    }
    if keys.len() != 16 {
        return Err(Error::KeyLength { expected: 16 });
    }
    if data.len() != 28 {
        return Err(Error::Malformed("SCP02 answer to INITIALIZE UPDATE is not 28 bytes"));
    }
    let sequence = &data[12..14];
    let card_challenge = &data[14..20];
    let card_cryptogram = &data[20..28];

    let derive = |key: &[u8], constant: [u8; 2]| {
        let mut input = [0u8; 16];
        input[..2].copy_from_slice(&constant);
        input[2..4].copy_from_slice(sequence);
        crypto::tdes_cbc_encrypt(key, &[0; 8], &input)
    };
    let enc = derive(&keys.enc, [0x01, 0x82]);
    let mac = derive(&keys.mac, [0x01, 0x01]);
    let dek = derive(&keys.dek, [0x01, 0x81]);

    let expected = crypto::tdes_mac(&enc, &crypto::pad80(&[&host_challenge[..], sequence, card_challenge].concat(), 8));
    if !crypto::same(&expected, card_cryptogram) {
        return Err(Error::CardCryptogram);
    }
    let host_cryptogram = crypto::tdes_mac(&enc, &crypto::pad80(&[sequence, card_challenge, &host_challenge[..]].concat(), 8));

    let header = [CLA_GP | 0x04, INS_EXTERNAL_AUTHENTICATE, SECURITY_LEVEL, 0x00, 0x10];
    let c_mac = crypto::retail_mac(&mac, &[0; 8], &crypto::pad80(&[&header[..], &host_cryptogram].concat(), 8));
    let session = Session {
        card,
        protocol: Protocol::Scp02 { i },
        key_version: 0,
        decrypted: false,
        isd: Vec::new(),
        state: State::Scp02 { enc, mac, dek, icv_encryption: i & 0x10 != 0, last_mac: c_mac },
    };
    session.external_authenticate(&[&host_cryptogram[..], &c_mac].concat())
}

fn scp03<'c>(card: &'c mut dyn Card, keys: &StaticKeys, host_challenge: [u8; 8], data: &[u8]) -> Result<Session<'c>> {
    let i = *data.get(12).ok_or(Error::Malformed("short answer to INITIALIZE UPDATE"))?;
    if i & 0x01 != 0 {
        return Err(Error::UnsupportedProtocol("SCP03 with 16-byte challenges"));
    }
    if !matches!(data.len(), 29 | 32) {
        return Err(Error::Malformed("SCP03 answer to INITIALIZE UPDATE has an unexpected length"));
    }
    let card_challenge = &data[13..21];
    let card_cryptogram = &data[21..29];
    let context = [&host_challenge[..], card_challenge].concat();
    let bits = (keys.len() * 8) as u16;

    let enc = crypto::scp03_kdf(&keys.enc, 0x04, bits, &context);
    let mac = crypto::scp03_kdf(&keys.mac, 0x06, bits, &context);
    let expected = crypto::scp03_kdf(&mac, 0x00, 64, &context);
    if !crypto::same(&expected, card_cryptogram) {
        return Err(Error::CardCryptogram);
    }
    let host_cryptogram = crypto::scp03_kdf(&mac, 0x01, 64, &context);

    let header = [CLA_GP | 0x04, INS_EXTERNAL_AUTHENTICATE, SECURITY_LEVEL, 0x00, 0x10];
    let chain = crypto::aes_cmac(&mac, &[&[0u8; 16][..], &header, &host_cryptogram].concat());
    let session = Session {
        card,
        protocol: Protocol::Scp03 { i },
        key_version: 0,
        decrypted: false,
        isd: Vec::new(),
        state: State::Scp03 { enc, mac, dek: Zeroizing::new(keys.dek.to_vec()), chain, counter: 0 },
    };
    session.external_authenticate(&[&host_cryptogram[..], &chain[..8]].concat())
}

impl<'c> Session<'c> {
    /// Sends EXTERNAL AUTHENTICATE, once. Its MAC is already computed.
    fn external_authenticate(self, data: &[u8]) -> Result<Self> {
        let command = Command::new(CLA_GP | 0x04, INS_EXTERNAL_AUTHENTICATE, SECURITY_LEVEL, 0x00, data, false);
        let response = apdu::transmit(self.card, &command)?;
        match response.sw {
            SW_OK => Ok(self),
            SW_AUTHENTICATION_FAILED | SW_SECURITY_STATUS_NOT_SATISFIED => Err(Error::KeysRefused),
            SW_AUTHENTICATION_BLOCKED => Err(Error::AuthenticationBlocked),
            sw => Err(Error::StatusWord(sw)),
        }
    }

    /// The protocol of this channel.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The version of the key set that opened it.
    pub fn key_version(&self) -> u8 {
        self.key_version
    }

    /// The AID of the security domain the channel is open with.
    pub fn isd(&self) -> &[u8] {
        &self.isd
    }

    /// Sends `command` through the channel: with a MAC, and with its data
    /// encrypted.
    pub(crate) fn send(&mut self, command: &Command) -> Result<Response> {
        let wrapped = self.wrap(command)?;
        let response = apdu::transmit(self.card, &wrapped)?;
        if !command.data.is_empty() && !self.decrypted {
            match (self.protocol, response.sw) {
                // The SCP03 cryptograms only prove the MAC key: a card that
                // refuses the first encrypted command could not decrypt it.
                (Protocol::Scp03 { .. }, SW_SECURITY_STATUS_NOT_SATISFIED) => return Err(Error::EncryptionKeyRefused),
                (_, SW_OK) => self.decrypted = true,
                _ => {}
            }
        }
        Ok(response)
    }

    fn wrap(&mut self, command: &Command) -> Result<Command> {
        let cla = command.cla | 0x04;
        let header = |length: usize| -> Result<[u8; 5]> {
            let lc = u8::try_from(length + 8).map_err(|_| Error::Malformed("command data too long for a secure channel"))?;
            Ok([cla, command.ins, command.p1, command.p2, lc])
        };
        let data = match &mut self.state {
            State::Scp02 { enc, mac, icv_encryption, last_mac, .. } => {
                let icv = if *icv_encryption { crypto::des_encrypt(mac, last_mac) } else { *last_mac };
                let mac_header = header(command.data.len())?;
                let c_mac = crypto::retail_mac(mac, &icv, &crypto::pad80(&[&mac_header[..], &command.data].concat(), 8));
                *last_mac = c_mac;
                let mut data = if command.data.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    crypto::tdes_cbc_encrypt(enc, &[0; 8], &crypto::pad80(&command.data, 8))
                };
                header(data.len())?;
                data.extend_from_slice(&c_mac);
                data
            }
            State::Scp03 { enc, mac, chain, counter, .. } => {
                // The counter moves for every command, with data or not.
                *counter += 1;
                let mut data = if command.data.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    let icv = crypto::aes_encrypt(enc, &counter.to_be_bytes());
                    crypto::aes_cbc_encrypt(enc, &icv, &crypto::pad80(&command.data, 16))
                };
                let header = header(data.len())?;
                *chain = crypto::aes_cmac(mac, &[&chain[..], &header, &data].concat());
                data.extend_from_slice(&chain[..8]);
                data
            }
        };
        Ok(Command { cla, ins: command.ins, p1: command.p1, p2: command.p2, data, le: command.le })
    }

    /// The largest command data that fits in one protected APDU.
    pub(crate) fn max_data(&self) -> usize {
        match self.state {
            // Padding adds 1 to 8 bytes, then the MAC 8: 239 + 1 = 240,
            // + 8 = 248.
            State::Scp02 { .. } => 239,
            // Padding to 16 adds 1 to 16 bytes: 223 + 1 = 224, + 8 = 232.
            State::Scp03 { .. } => 223,
        }
    }

    /// Encrypts a new key with the data encryption key, as PUT KEY wants
    /// it, and gives its check value.
    #[cfg_attr(not(test), expect(dead_code, reason = "first used by the key change"))]
    pub(crate) fn encrypt_key(&self, key: &[u8]) -> (Zeroizing<Vec<u8>>, [u8; 3]) {
        match &self.state {
            State::Scp02 { dek, .. } => {
                let check = crypto::tdes_ecb_encrypt(key, &[0; 8]);
                (crypto::tdes_ecb_encrypt(dek, key), [check[0], check[1], check[2]])
            }
            State::Scp03 { dek, .. } => {
                let check = crypto::aes_encrypt(key, &[0x01; 16]);
                (crypto::aes_cbc_encrypt(dek, &[0; 16], key), [check[0], check[1], check[2]])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::read_registry;
    use crate::testing::FakeIsd;

    const HOST: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// The APDUs below were computed by an independent implementation in
    /// Python, written from the specifications with the `cryptography`
    /// library, for the sample keys and the fake card's challenge.
    #[test]
    fn scp03_matches_an_independent_implementation() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        let mut session = open_with_challenge(&mut card, &FakeIsd::sample_keys(), None, HOST).unwrap();
        assert_eq!(session.protocol(), Protocol::Scp03 { i: 0x70 });
        assert_eq!(session.key_version(), 0x30);
        read_registry(&mut session).unwrap();
        assert!(card.commands.contains(&hex("848203001093b1552f5703d2a882863945287a5b3a")));
        assert!(card.commands.contains(&hex("84f28002189442ecc5ecfebb6c05ec5f1a2e6510a4eba2fbdc2b73f7f200")));
    }

    #[test]
    fn scp02_matches_an_independent_implementation() {
        let mut card = FakeIsd::guarded().with_scp02(FakeIsd::sample_registry());
        let mut session = open_with_challenge(&mut card, &FakeIsd::sample_keys(), None, HOST).unwrap();
        assert_eq!(session.protocol(), Protocol::Scp02 { i: SCP02_DEFAULT_I });
        read_registry(&mut session).unwrap();
        assert!(card.commands.contains(&hex("8482030010ccac641c1181f1de23ef741c54772830")));
        assert!(card.commands.contains(&hex("84f2800210c982cb827289dd96d6a665268816375c00")));
    }

    #[test]
    fn stops_before_authenticating_when_the_card_does_not_know_the_keys() {
        for mut card in [FakeIsd::guarded().with_scp03(Vec::new()), FakeIsd::guarded().with_scp02(Vec::new())] {
            let wrong = StaticKeys::new(&[0x11; 16], &[0x22; 16], &[0x33; 16]).unwrap();
            assert_eq!(open(&mut card, &wrong, None).err(), Some(Error::CardCryptogram));
            assert_eq!(card.initialize_updates, 1);
            assert_eq!(card.external_authentications, 0);
        }
    }

    #[test]
    fn a_wrong_scp02_mac_key_costs_exactly_one_attempt() {
        // SCP02 checks the card's cryptogram with the encryption key only.
        let mut card = FakeIsd::guarded().with_scp02(Vec::new());
        let [enc, _, dek] = FakeIsd::sample_key_bytes();
        let keys = StaticKeys::new(&enc, &[0x22; 16], &dek).unwrap();
        assert_eq!(open(&mut card, &keys, None).err(), Some(Error::KeysRefused));
        assert_eq!((card.initialize_updates, card.external_authentications), (1, 1));
        assert_eq!(card.failed_authentications, 1);
    }

    #[test]
    fn a_wrong_scp03_encryption_key_shows_on_the_first_encrypted_command() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        let [_, mac, dek] = FakeIsd::sample_key_bytes();
        let keys = StaticKeys::new(&[0x11; 16], &mac, &dek).unwrap();
        let mut session = open(&mut card, &keys, None).unwrap();
        assert_eq!(read_registry(&mut session).unwrap_err(), Error::EncryptionKeyRefused);
        assert_eq!(card.failed_authentications, 0);
    }

    #[test]
    fn asks_for_a_key_version() {
        let mut card = FakeIsd::guarded().with_scp03(Vec::new());
        let keys = FakeIsd::sample_keys().with_version(0x31);
        assert_eq!(open(&mut card, &keys, None).err(), Some(Error::KeyVersionNotFound));
        assert_eq!(card.external_authentications, 0);
        open(&mut card, &FakeIsd::sample_keys().with_version(0x30), None).unwrap();
    }

    #[test]
    fn refuses_what_it_cannot_do_before_authenticating() {
        let mut card = FakeIsd::guarded().with_scp02(Vec::new());
        let long = StaticKeys::new(&[0x40; 32], &[0x41; 32], &[0x42; 32]).unwrap();
        assert_eq!(open(&mut card, &long, None).err(), Some(Error::KeyLength { expected: 16 }));
        let implicit = Some(0x0a);
        assert!(matches!(open(&mut card, &FakeIsd::sample_keys(), implicit).err(), Some(Error::UnsupportedProtocol(_))));
        assert_eq!(card.external_authentications, 0);
    }

    #[test]
    fn keeps_the_mac_chain_over_many_commands() {
        for mut card in [
            FakeIsd::guarded().with_scp03(FakeIsd::sample_registry()),
            FakeIsd::guarded().with_scp02(FakeIsd::sample_registry()),
        ] {
            card.page_size = 1;
            let mut session = open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            let registry = read_registry(&mut session).unwrap();
            assert_eq!(registry.load_files.len(), 7);
            assert_eq!(card.plain_commands.len(), 10);
        }
    }

    #[test]
    fn encrypts_keys_for_put_key() {
        let mut card = FakeIsd::guarded().with_scp03(Vec::new());
        let session = open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
        let (encrypted, check) = session.encrypt_key(&[0x40; 16]);
        assert_eq!(encrypted.len(), 16);
        assert_ne!(encrypted[..], [0x40; 16]);
        assert_eq!(check, crypto::aes_encrypt(&[0x40; 16], &[1; 16])[..3]);
    }
}
