//! The PINs of the OpenPGP card application (OpenPGP Smart Card
//! Application 3.4, sections 7.2.2 to 7.2.4).
//!
//! PW1 is the user PIN, PW3 the admin PIN. Changing a PIN needs the
//! current one; unblocking the user PIN needs the admin PIN. Every function
//! selects the application first and, at the end, asks the card to forget
//! any PIN it validated on the way.

use zeroize::Zeroizing;

use crate::apdu::{self, Card, SW_AUTHENTICATION_BLOCKED, SW_OK, SW_REFERENCE_NOT_FOUND, SW_SECURITY_STATUS_NOT_SATISFIED};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The OpenPGP application identifier, without version and serial.
pub const AID: [u8; 6] = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];

const INS_VERIFY: u8 = 0x20;
const INS_CHANGE_REFERENCE_DATA: u8 = 0x24;
const INS_RESET_RETRY_COUNTER: u8 = 0x2c;
const INS_PUT_DATA: u8 = 0xda;
const PW1: u8 = 0x81;
const PW1_OTHER: u8 = 0x82;
const PW3: u8 = 0x83;
const TAG_AID: u16 = 0x004f;
const TAG_PW_STATUS: u16 = 0x00c4;
const TAG_KDF: u16 = 0x00f9;

/// The specification's shortest PINs, in bytes.
pub const USER_PIN_MIN: usize = 6;
/// The specification's shortest admin PIN, in bytes.
pub const ADMIN_PIN_MIN: usize = 8;

/// Which PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pin {
    /// PW1, used to sign, decrypt and authenticate.
    User,
    /// PW3, used to manage the card.
    Admin,
}

impl Pin {
    /// The shortest new PIN the specification allows, in bytes.
    pub fn min_length(self) -> usize {
        match self {
            Self::User => USER_PIN_MIN,
            Self::Admin => ADMIN_PIN_MIN,
        }
    }

    fn reference(self) -> u8 {
        match self {
            Self::User => PW1,
            Self::Admin => PW3,
        }
    }
}

/// A PIN retry counter and the longest PIN the card takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counter {
    /// Attempts left.
    pub tries: u8,
    /// The longest PIN, in bytes.
    pub max_length: u8,
}

/// What the OpenPGP application reports about itself and its PINs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The specification version the application implements.
    pub version: (u8, u8),
    /// The manufacturer code.
    pub manufacturer: u16,
    /// The serial number.
    pub serial: u32,
    /// The user PIN (PW1).
    pub user: Counter,
    /// The resetting code, which can unblock the user PIN.
    pub reset_code: Counter,
    /// The admin PIN (PW3).
    pub admin: Counter,
    /// Whether the user PIN must be entered for each signature, rather
    /// than once until the card is reset (GnuPG's `forcesig`).
    pub pin_for_each_signature: bool,
    /// Whether PINs go through a key derivation function before they are
    /// sent, which this crate does not support.
    pub kdf: bool,
}

impl Status {
    /// The serial as GnuPG shows it: manufacturer and serial in hex.
    pub fn serial_number(&self) -> String {
        format!("{:04X}{:08X}", self.manufacturer, self.serial)
    }

    /// The counter of `pin`.
    pub fn counter(&self, pin: Pin) -> Counter {
        match pin {
            Pin::User => self.user,
            Pin::Admin => self.admin,
        }
    }
}

/// Selects the application and reads its status. This never uses up an
/// attempt.
pub fn status(card: &mut dyn Card) -> Result<Status> {
    apdu::select(card, &AID)?;
    read_status(card)
}

/// Changes `pin` from `current` to `new`.
///
/// A wrong `current` PIN uses up an attempt and fails with
/// [`Error::WrongPin`]; this function never retries. This writes to the
/// card.
pub fn change_pin(card: &mut dyn Card, pin: Pin, current: &Secret, new: &Secret) -> Result<()> {
    apdu::select(card, &AID)?;
    let status = read_status(card)?;
    check_new(&status, pin, new)?;
    let counter = status.counter(pin);
    if counter.tries == 0 {
        return Err(Error::Blocked);
    }
    current.check_length(1, usize::from(counter.max_length))?;

    let mut data = Zeroizing::new(Vec::with_capacity(current.len() + new.len()));
    data.extend_from_slice(current.bytes());
    data.extend_from_slice(new.bytes());
    let response = apdu::send(card, INS_CHANGE_REFERENCE_DATA, 0x00, pin.reference(), &data, None)?;
    let result = check_pin_response(card, response.sw, pin);
    forget_pins(card);
    result
}

/// Unblocks the user PIN with the admin PIN and sets it to `new`.
///
/// A wrong admin PIN uses up an attempt of the admin PIN and fails with
/// [`Error::WrongPin`]; this function never retries. This writes to the
/// card.
pub fn reset_user_pin(card: &mut dyn Card, admin: &Secret, new: &Secret) -> Result<()> {
    apdu::select(card, &AID)?;
    let status = read_status(card)?;
    check_new(&status, Pin::User, new)?;
    if status.admin.tries == 0 {
        return Err(Error::Blocked);
    }
    admin.check_length(1, usize::from(status.admin.max_length))?;

    let result = (|| {
        let response = apdu::send(card, INS_VERIFY, 0x00, PW3, admin.bytes(), None)?;
        check_pin_response(card, response.sw, Pin::Admin)?;
        apdu::send(card, INS_RESET_RETRY_COUNTER, 0x02, PW1, new.bytes(), None)?.ok().map(drop)
    })();
    forget_pins(card);
    result
}

/// Makes the card ask for the user PIN before each signature, or only
/// once, as `each_signature` says. This needs the admin PIN.
///
/// A wrong admin PIN uses up an attempt and fails with
/// [`Error::WrongPin`]; this function never retries. This writes to the
/// card.
pub fn set_pin_for_each_signature(card: &mut dyn Card, admin: &Secret, each_signature: bool) -> Result<()> {
    apdu::select(card, &AID)?;
    let status = read_status(card)?;
    if status.kdf {
        return Err(Error::Unsupported("a key derivation function for PINs"));
    }
    if status.admin.tries == 0 {
        return Err(Error::Blocked);
    }
    admin.check_length(1, usize::from(status.admin.max_length))?;

    let result = (|| {
        let response = apdu::send(card, INS_VERIFY, 0x00, PW3, admin.bytes(), None)?;
        check_pin_response(card, response.sw, Pin::Admin)?;
        // PW status byte 1: 00 = once per signature, 01 = several.
        let value = if each_signature { 0x00 } else { 0x01 };
        let [p1, p2] = TAG_PW_STATUS.to_be_bytes();
        apdu::send(card, INS_PUT_DATA, p1, p2, &[value], None)?.ok().map(drop)
    })();
    forget_pins(card);
    result
}

fn check_new(status: &Status, pin: Pin, new: &Secret) -> Result<()> {
    if status.kdf {
        return Err(Error::Unsupported("a key derivation function for PINs"));
    }
    new.check_length(pin.min_length(), usize::from(status.counter(pin).max_length))?;
    Ok(())
}

/// Turns the status word of a PIN check into a result, reading the counter
/// again after a failure.
fn check_pin_response(card: &mut dyn Card, sw: u16, pin: Pin) -> Result<()> {
    match sw {
        SW_OK => Ok(()),
        SW_AUTHENTICATION_BLOCKED => Err(Error::Blocked),
        sw if sw == SW_SECURITY_STATUS_NOT_SATISFIED || apdu::retries_in(sw).is_some() => {
            let retries = read_status(card).ok().map(|s| s.counter(pin).tries).or(apdu::retries_in(sw));
            Err(if retries == Some(0) { Error::Blocked } else { Error::WrongPin { retries } })
        }
        sw => Err(Error::StatusWord(sw)),
    }
}

/// Asks the card to forget every validated PIN. Cards older than version
/// 3.4 do not know this form of VERIFY; their refusal is harmless.
fn forget_pins(card: &mut dyn Card) {
    for reference in [PW1, PW1_OTHER, PW3] {
        let _ = apdu::send(card, INS_VERIFY, 0xff, reference, &[], None);
    }
}

fn read_status(card: &mut dyn Card) -> Result<Status> {
    let aid = apdu::get_data(card, TAG_AID)?.ok()?;
    let aid = strip_tag(&aid, 0x4f);
    if aid.len() < 14 || aid[..6] != AID {
        return Err(Error::Malformed("unexpected application identifier"));
    }
    let pw = apdu::get_data(card, TAG_PW_STATUS)?.ok()?;
    let pw = strip_tag(&pw, 0xc4);
    let &[validity, max_pw1, max_rc, max_pw3, tries_pw1, tries_rc, tries_pw3, ..] = pw else {
        return Err(Error::Malformed("PW status bytes too short"));
    };
    let kdf = match apdu::get_data(card, TAG_KDF)? {
        response if response.is_ok() => {
            // KDF-DO: 81 01 00 means none, 81 01 03 iterated and salted.
            strip_tag(&response.data, 0xf9).starts_with(&[0x81, 0x01, 0x03])
        }
        response if response.sw == SW_REFERENCE_NOT_FOUND => false,
        // Cards before version 3.3 do not know the KDF-DO.
        _ => false,
    };
    let counter = |tries: u8, max: u8| Counter { tries, max_length: max & 0x7f };
    Ok(Status {
        version: (aid[6], aid[7]),
        manufacturer: u16::from_be_bytes([aid[8], aid[9]]),
        serial: u32::from_be_bytes([aid[10], aid[11], aid[12], aid[13]]),
        user: counter(tries_pw1, max_pw1),
        reset_code: counter(tries_rc, max_rc),
        admin: counter(tries_pw3, max_pw3),
        pin_for_each_signature: validity == 0x00,
        kdf,
    })
}

/// Some cards return a data object with its tag and length, others only
/// its value.
fn strip_tag(data: &[u8], tag: u8) -> &[u8] {
    match data {
        [t, len, rest @ ..] if *t == tag && usize::from(*len) == rest.len() => rest,
        _ => data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeOpenPgp;

    fn secret(s: &str) -> Secret {
        Secret::new(s).unwrap()
    }

    #[test]
    fn reads_the_status_of_a_fresh_card() {
        let mut card = FakeOpenPgp::new();
        let status = status(&mut card).unwrap();
        assert_eq!(status.version, (3, 4));
        assert_eq!(status.serial_number(), "FFFE12345678");
        assert_eq!((status.user.tries, status.reset_code.tries, status.admin.tries), (3, 0, 3));
        assert_eq!(status.user.max_length, 0x7f);
        assert!(!status.kdf);
        assert_eq!(card.verifications, 0);
    }

    #[test]
    fn changes_both_pins() {
        let mut card = FakeOpenPgp::new();
        change_pin(&mut card, Pin::User, &secret("123456"), &secret("néo-654321")).unwrap();
        change_pin(&mut card, Pin::Admin, &secret("12345678"), &secret("admin-87654321")).unwrap();
        assert_eq!(card.user, "néo-654321".as_bytes());
        assert_eq!(card.admin, b"admin-87654321");
        assert!(!card.admin_validated, "the admin PIN is forgotten afterwards");
    }

    #[test]
    fn a_wrong_pin_costs_one_attempt_and_is_never_retried() {
        let mut card = FakeOpenPgp::new();
        let error = change_pin(&mut card, Pin::User, &secret("000000"), &secret("654321")).unwrap_err();
        assert_eq!(error, Error::WrongPin { retries: Some(2) });
        assert_eq!(card.user, b"123456");
        assert_eq!(card.verifications, 1);
    }

    #[test]
    fn the_last_wrong_pin_reports_a_block() {
        let mut card = FakeOpenPgp::new();
        card.user_tries = 1;
        let error = change_pin(&mut card, Pin::User, &secret("000000"), &secret("654321")).unwrap_err();
        assert_eq!(error, Error::Blocked);
        // Nothing more is sent to a blocked PIN.
        let before = card.verifications;
        assert_eq!(change_pin(&mut card, Pin::User, &secret("123456"), &secret("654321")).unwrap_err(), Error::Blocked);
        assert_eq!(card.verifications, before);
    }

    #[test]
    fn short_new_pins_are_never_sent() {
        let mut card = FakeOpenPgp::new();
        let error = change_pin(&mut card, Pin::Admin, &secret("12345678"), &secret("1234567")).unwrap_err();
        assert_eq!(error, Error::Secret(crate::SecretError::TooShort { min: 8 }));
        assert_eq!(card.verifications, 0);
    }

    #[test]
    fn unblocks_the_user_pin_with_the_admin_pin() {
        let mut card = FakeOpenPgp::new();
        card.user_tries = 0;
        reset_user_pin(&mut card, &secret("12345678"), &secret("246810")).unwrap();
        assert_eq!(card.user, b"246810");
        assert_eq!(card.user_tries, 3);
        assert!(!card.admin_validated);

        let error = reset_user_pin(&mut card, &secret("00000000"), &secret("135790")).unwrap_err();
        assert_eq!(error, Error::WrongPin { retries: Some(2) });
        assert_eq!(card.user, b"246810");
    }

    #[test]
    fn switches_the_signature_pin_policy_with_the_admin_pin() {
        let mut card = FakeOpenPgp::new();
        assert!(status(&mut card).unwrap().pin_for_each_signature);
        set_pin_for_each_signature(&mut card, &secret("12345678"), false).unwrap();
        assert!(!status(&mut card).unwrap().pin_for_each_signature);
        assert!(!card.admin_validated, "the admin PIN is forgotten afterwards");
        set_pin_for_each_signature(&mut card, &secret("12345678"), true).unwrap();
        assert!(card.force_signature_pin);

        let error = set_pin_for_each_signature(&mut card, &secret("00000000"), false).unwrap_err();
        assert_eq!(error, Error::WrongPin { retries: Some(2) });
        assert!(card.force_signature_pin);
    }

    #[test]
    fn refuses_cards_that_derive_pins() {
        let mut card = FakeOpenPgp::new();
        card.kdf = true;
        assert!(status(&mut card).unwrap().kdf);
        let error = change_pin(&mut card, Pin::User, &secret("123456"), &secret("654321")).unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)));
        assert_eq!(card.verifications, 0);
    }

    #[test]
    fn a_card_without_openpgp_says_so() {
        let mut card = FakeOpenPgp::new();
        card.present = false;
        assert_eq!(status(&mut card).unwrap_err(), Error::NotPresent);
    }
}
