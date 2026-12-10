//! The PIN and PUK of the PIV card application (NIST SP 800-73-4, part 2,
//! sections 3.2.1 to 3.2.3).
//!
//! The PIN unlocks the keys; the PUK unblocks the PIN. Both are 6 to 8
//! bytes, padded with `FF` to 8 bytes on the wire.

use zeroize::Zeroizing;

use crate::apdu::{self, Card, SW_AUTHENTICATION_BLOCKED, SW_OK};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The PIV application identifier, without version.
pub const AID: [u8; 5] = [0xa0, 0x00, 0x00, 0x03, 0x08];

const INS_VERIFY: u8 = 0x20;
const INS_CHANGE_REFERENCE_DATA: u8 = 0x24;
const INS_RESET_RETRY_COUNTER: u8 = 0x2c;
const PIN_REFERENCE: u8 = 0x80;
const PUK_REFERENCE: u8 = 0x81;
/// The shortest PIN or PUK, in bytes.
pub const MIN_LENGTH: usize = 6;
/// The longest PIN or PUK, in bytes.
pub const MAX_LENGTH: usize = 8;

/// Which secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pin {
    /// The PIV card application PIN.
    Pin,
    /// The PIN unblocking key.
    Puk,
}

impl Pin {
    fn reference(self) -> u8 {
        match self {
            Self::Pin => PIN_REFERENCE,
            Self::Puk => PUK_REFERENCE,
        }
    }
}

/// What the PIV application reports about its PIN.
///
/// The standard has no way to read the PUK counter without trying it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// PIN attempts left, unless the PIN is already verified in this
    /// session, in which case the card does not say.
    pub pin_tries: Option<u8>,
}

/// Selects the application and reads the PIN counter. This never uses up
/// an attempt.
pub fn status(card: &mut dyn Card) -> Result<Status> {
    apdu::select(card, &AID)?;
    let response = apdu::send(card, INS_VERIFY, 0x00, PIN_REFERENCE, &[], None)?;
    let pin_tries = match response.sw {
        SW_OK => None,
        SW_AUTHENTICATION_BLOCKED => Some(0),
        sw => Some(apdu::retries_in(sw).ok_or(Error::StatusWord(sw))?),
    };
    Ok(Status { pin_tries })
}

/// Changes the PIN or the PUK from `current` to `new`.
///
/// A wrong `current` value uses up an attempt and fails with
/// [`Error::WrongPin`]; this function never retries. This writes to the
/// card.
pub fn change(card: &mut dyn Card, pin: Pin, current: &Secret, new: &Secret) -> Result<()> {
    new.check_length(MIN_LENGTH, MAX_LENGTH)?;
    current.check_length(1, MAX_LENGTH)?;
    apdu::select(card, &AID)?;
    let data = pair(current, new);
    let response = apdu::send(card, INS_CHANGE_REFERENCE_DATA, 0x00, pin.reference(), &data, None)?;
    let result = check(response.sw);
    forget_pin(card);
    result
}

/// Unblocks the PIN with the PUK and sets it to `new`.
///
/// A wrong PUK uses up an attempt of the PUK and fails with
/// [`Error::WrongPin`]; this function never retries. This writes to the
/// card.
pub fn unblock_pin(card: &mut dyn Card, puk: &Secret, new: &Secret) -> Result<()> {
    new.check_length(MIN_LENGTH, MAX_LENGTH)?;
    puk.check_length(1, MAX_LENGTH)?;
    apdu::select(card, &AID)?;
    let data = pair(puk, new);
    let response = apdu::send(card, INS_RESET_RETRY_COUNTER, 0x00, PIN_REFERENCE, &data, None)?;
    let result = check(response.sw);
    forget_pin(card);
    result
}

fn check(sw: u16) -> Result<()> {
    match sw {
        SW_OK => Ok(()),
        SW_AUTHENTICATION_BLOCKED => Err(Error::Blocked),
        sw => match apdu::retries_in(sw) {
            Some(0) => Err(Error::Blocked),
            Some(retries) => Err(Error::WrongPin { retries: Some(retries) }),
            None => Err(Error::StatusWord(sw)),
        },
    }
}

/// Two secrets, each padded with `FF` to 8 bytes.
fn pair(first: &Secret, second: &Secret) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(vec![0xff; 2 * MAX_LENGTH]);
    data[..first.len()].copy_from_slice(first.bytes());
    data[MAX_LENGTH..MAX_LENGTH + second.len()].copy_from_slice(second.bytes());
    data
}

/// Asks the card to forget a verified PIN (SP 800-73-4 VERIFY with
/// P1 = FF). Older cards refuse; that is harmless.
fn forget_pin(card: &mut dyn Card) {
    let _ = apdu::send(card, INS_VERIFY, 0xff, PIN_REFERENCE, &[], None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakePiv;

    fn secret(s: &str) -> Secret {
        Secret::new(s).unwrap()
    }

    #[test]
    fn reads_the_pin_counter() {
        let mut card = FakePiv::new();
        assert_eq!(status(&mut card).unwrap().pin_tries, Some(3));
        card.pin_tries = 0;
        assert_eq!(status(&mut card).unwrap().pin_tries, Some(0));
    }

    #[test]
    fn changes_the_pin_and_the_puk() {
        let mut card = FakePiv::new();
        change(&mut card, Pin::Pin, &secret("123456"), &secret("24681357")).unwrap();
        change(&mut card, Pin::Puk, &secret("12345678"), &secret("87654321")).unwrap();
        assert_eq!(card.pin, b"24681357");
        assert_eq!(card.puk, b"87654321");
    }

    #[test]
    fn a_wrong_pin_reports_the_attempts_left() {
        let mut card = FakePiv::new();
        let error = change(&mut card, Pin::Pin, &secret("000000"), &secret("654321")).unwrap_err();
        assert_eq!(error, Error::WrongPin { retries: Some(2) });
        assert_eq!(card.pin, b"123456");
    }

    #[test]
    fn unblocks_the_pin_with_the_puk() {
        let mut card = FakePiv::new();
        card.pin_tries = 0;
        unblock_pin(&mut card, &secret("12345678"), &secret("135790")).unwrap();
        assert_eq!(card.pin, b"135790");
        assert_eq!(card.pin_tries, 3);
    }

    #[test]
    fn rejects_lengths_before_sending() {
        let mut card = FakePiv::new();
        let error = change(&mut card, Pin::Pin, &secret("123456"), &secret("123456789")).unwrap_err();
        assert_eq!(error, Error::Secret(crate::SecretError::TooLong { max: 8 }));
        assert_eq!(card.commands, 0);
    }
}
