// SPDX-License-Identifier: GPL-3.0-or-later

//! Replaces the keys of the security domain (GlobalPlatform Card
//! Specification 2.3.1, 11.8 PUT KEY), then checks the new ones.
//!
//! The new keys travel encrypted with the data encryption key of the
//! channel, with their key check values; the card answers with the check
//! values it computed, which must match. Then a new secure channel is
//! opened with the new keys and the registry read through it: only that
//! proves the card took them.
//!
//! A card in its factory state uses key version FF, which on JCOP cards is
//! an initial set that the first PUT KEY replaces whatever version it
//! names. Sésame then adds version 01; on other cards it replaces the
//! current set and keeps its version. Either way the old keys stop
//! working, except on a card that keeps an FF set beside the new one,
//! which [`Changed::old_set_remains`] reports.

use zeroize::Zeroizing;

use crate::apdu::{CLA_GP, Command, SW_OK};
use crate::error::{Error, Result};
use crate::keys::StaticKeys;
use crate::registry::{AdminView, read_with};
use crate::scp::{self, Protocol, Session};
use iso7816::Card;

const INS_PUT_KEY: u8 = 0xd8;
/// P2: several keys, starting with key identifier 1.
const MULTIPLE_KEYS_FROM_1: u8 = 0x81;
const KEY_TYPE_DES: u8 = 0x80;
const KEY_TYPE_AES: u8 = 0x88;
/// The key version of the initial key set of JCOP cards.
const INITIAL_VERSION: u8 = 0xff;

/// Where a key change stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Before the card took the new keys: the old ones still work.
    NothingChanged(Error),
    /// The card took the new keys, but a channel with them could not be
    /// opened or used. Both sets must be kept until this is understood.
    Unverified(Error),
}

/// A key change that the card proved.
#[derive(Debug)]
pub struct Changed {
    /// The new keys, with their key version.
    pub keys: StaticKeys,
    /// The card, read through a channel opened with the new keys.
    pub view: AdminView,
    /// Whether the card still lists a factory (FF) key set beside the new
    /// one: its keys, often public, still work.
    pub old_set_remains: bool,
}

/// The P1 of PUT KEY and the version of the new set: add version 01
/// beside an initial FF set, otherwise replace the current set in place.
pub fn plan_versions(current: u8) -> (u8, u8) {
    if current == INITIAL_VERSION { (0x00, 0x01) } else { (current, current) }
}

/// Replaces the keys that `current` opens with `new`, then opens a channel
/// with `new` to check them. One attempt with each set; nothing is
/// retried.
pub fn change_keys(
    card: &mut dyn Card,
    current: &StaticKeys,
    new: StaticKeys,
    scp02_i: Option<u8>,
) -> std::result::Result<Changed, Failure> {
    if new.len() != current.len() {
        return Err(Failure::NothingChanged(Error::KeyLength { expected: current.len() }));
    }
    let version = {
        let mut session = scp::open(card, current, scp02_i).map_err(Failure::NothingChanged)?;
        put_keys(&mut session, &new).map_err(|error| match error {
            // The card answered 9000 with other check values: it may hold
            // keys that are not the ones shown.
            Error::KeyCheck => Failure::Unverified(error),
            error => Failure::NothingChanged(error),
        })?
    };
    let keys = new.with_version(version);
    let view = scp::open(card, &keys, scp02_i).and_then(|mut session| read_with(&mut session)).map_err(Failure::Unverified)?;
    let old_set_remains = version != INITIAL_VERSION
        && view.keys.given().is_some_and(|keys| keys.iter().any(|key| key.version == INITIAL_VERSION));
    Ok(Changed { keys, view, old_set_remains })
}

/// Sends PUT KEY with the three keys of `new`, and gives the version of
/// the new set.
fn put_keys(session: &mut Session<'_>, new: &StaticKeys) -> Result<u8> {
    let (p1, version) = plan_versions(session.key_version());
    let key_type = match session.protocol() {
        Protocol::Scp02 { .. } => KEY_TYPE_DES,
        Protocol::Scp03 { .. } => KEY_TYPE_AES,
    };
    let mut data = Zeroizing::new(vec![version]);
    let mut checks = Vec::new();
    for key in [&new.enc, &new.mac, &new.dek] {
        let (encrypted, check) = session.encrypt_key(key);
        data.push(key_type);
        if key_type == KEY_TYPE_AES {
            data.push(u8::try_from(encrypted.len() + 1).map_err(|_| Error::Malformed("key too long"))?);
            data.push(u8::try_from(key.len()).map_err(|_| Error::Malformed("key too long"))?);
        } else {
            data.push(u8::try_from(encrypted.len()).map_err(|_| Error::Malformed("key too long"))?);
        }
        data.extend_from_slice(&encrypted);
        data.push(check.len() as u8);
        data.extend_from_slice(&check);
        checks.extend_from_slice(&check);
    }
    let command = Command { cla: CLA_GP, ins: INS_PUT_KEY, p1, p2: MULTIPLE_KEYS_FROM_1, data, le: true };
    let response = session.send(&command)?;
    if response.sw != SW_OK {
        return Err(Error::StatusWord(response.sw));
    }
    // The answer: the key version, then the check value of each key.
    match response.data.split_first() {
        Some((&answered, rest)) if answered == version && rest == checks.as_slice() => Ok(version),
        _ => Err(Error::KeyCheck),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeIsd;

    fn new_keys(length: usize) -> StaticKeys {
        StaticKeys::new(&vec![0x11; length], &vec![0x22; length], &vec![0x33; length]).unwrap()
    }

    #[test]
    fn plans_versions_as_jcop_expects() {
        assert_eq!(plan_versions(0xff), (0x00, 0x01));
        assert_eq!(plan_versions(0x30), (0x30, 0x30));
    }

    #[test]
    fn changes_scp03_keys_and_proves_them() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        let changed = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(16), None).unwrap();
        assert_eq!(changed.keys.version(), 0x30);
        assert!(!changed.old_set_remains);
        let scp = card.scp.as_ref().unwrap();
        assert_eq!((scp.enc.as_slice(), scp.mac.as_slice(), scp.dek.as_slice()), (&[0x11; 16][..], &[0x22; 16][..], &[0x33; 16][..]));
        // The old keys no longer open a channel; the new ones do.
        assert_eq!(scp::open(&mut card, &FakeIsd::sample_keys(), None).err(), Some(Error::CardCryptogram));
        assert!(scp::open(&mut card, &changed.keys, None).is_ok());
    }

    #[test]
    fn changes_scp02_keys() {
        let mut card = FakeIsd::guarded().with_scp02(FakeIsd::sample_registry());
        let changed = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(16), None).unwrap();
        assert_eq!(card.scp.as_ref().unwrap().dek, [0x33; 16]);
        assert!(scp::open(&mut card, &changed.keys, None).is_ok());
    }

    #[test]
    fn adds_version_01_beside_an_initial_set() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        card.scp.as_mut().unwrap().version = 0xff;
        let changed = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(16), None).unwrap();
        assert_eq!(changed.keys.version(), 0x01);
        assert_eq!(card.scp.as_ref().unwrap().version, 0x01);
        assert_eq!(card.plain_commands.iter().find(|c| c[1] == INS_PUT_KEY).unwrap()[2..4], [0x00, 0x81]);
    }

    #[test]
    fn changes_nothing_when_refused() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        card.refuse_put_key = Some(0x6a80);
        let failure = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(16), None).unwrap_err();
        assert_eq!(failure, Failure::NothingChanged(Error::StatusWord(0x6a80)));
        assert!(scp::open(&mut card, &FakeIsd::sample_keys(), None).is_ok());

        let short = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(32), None).unwrap_err();
        assert_eq!(short, Failure::NothingChanged(Error::KeyLength { expected: 16 }));
    }

    #[test]
    fn reports_keys_the_card_does_not_accept_afterwards() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        card.garble_put_key = true;
        let failure = change_keys(&mut card, &FakeIsd::sample_keys(), new_keys(16), None).unwrap_err();
        assert!(matches!(failure, Failure::Unverified(_)), "{failure:?}");
    }
}
