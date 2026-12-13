//! Command APDUs of GlobalPlatform, and how they are sent.

use iso7816::{Card, Response};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The class byte of GlobalPlatform commands in the clear.
pub(crate) const CLA_GP: u8 = 0x80;
/// The class byte of interindustry commands.
pub(crate) const CLA_ISO: u8 = 0x00;

pub(crate) const INS_SELECT: u8 = 0xa4;
pub(crate) const INS_GET_DATA: u8 = 0xca;

pub(crate) const SW_OK: u16 = 0x9000;
/// SELECT succeeded, but the card is locked (GlobalPlatform 2.3.1, 11.9.4).
pub(crate) const SW_CARD_LOCKED: u16 = 0x6283;
pub(crate) const SW_SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
pub(crate) const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
pub(crate) const SW_WRONG_DATA: u16 = 0x6a80;
pub(crate) const SW_FUNCTION_NOT_SUPPORTED: u16 = 0x6a81;
pub(crate) const SW_FILE_NOT_FOUND: u16 = 0x6a82;
pub(crate) const SW_INCORRECT_P1_P2: u16 = 0x6a86;
pub(crate) const SW_REFERENCE_NOT_FOUND: u16 = 0x6a88;
pub(crate) const SW_WRONG_P1_P2: u16 = 0x6b00;
pub(crate) const SW_INS_NOT_SUPPORTED: u16 = 0x6d00;
pub(crate) const SW_CLA_NOT_SUPPORTED: u16 = 0x6e00;

/// A short command APDU, before any secure messaging.
pub(crate) struct Command {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    /// The command data, wiped when dropped: it may carry keys.
    pub data: Zeroizing<Vec<u8>>,
    /// Whether to ask for response data (`Le` = 00).
    pub le: bool,
}

impl Command {
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: bool) -> Self {
        Self { cla, ins, p1, p2, data: Zeroizing::new(data.to_vec()), le }
    }

    /// The bytes sent to the card.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let lc = u8::try_from(self.data.len()).map_err(|_| Error::Malformed("command data longer than 255 bytes"))?;
        let mut apdu = Zeroizing::new(Vec::with_capacity(6 + self.data.len()));
        apdu.extend_from_slice(&[self.cla, self.ins, self.p1, self.p2]);
        if lc > 0 {
            apdu.push(lc);
            apdu.extend_from_slice(&self.data);
        }
        if self.le {
            apdu.push(0x00);
        }
        Ok(apdu)
    }
}

/// Sends a command as it is and logs only its header and status word.
pub(crate) fn transmit(card: &mut dyn Card, command: &Command) -> Result<Response> {
    let response = card.transmit(&command.encode()?)?;
    log::debug!(
        "CLA {:02X} INS {:02X} P1 {:02X} P2 {:02X}: SW {:04X}",
        command.cla,
        command.ins,
        command.p1,
        command.p2,
        response.sw
    );
    Ok(response)
}

/// Whether a status word says that the card does not give this
/// information at all, as opposed to refusing it.
pub(crate) fn means_absent(sw: u16) -> bool {
    matches!(
        sw,
        SW_FUNCTION_NOT_SUPPORTED
            | SW_FILE_NOT_FOUND
            | SW_INCORRECT_P1_P2
            | SW_REFERENCE_NOT_FOUND
            | SW_WRONG_P1_P2
            | SW_INS_NOT_SUPPORTED
            | SW_CLA_NOT_SUPPORTED
            | SW_WRONG_DATA
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_the_four_cases() {
        let encode = |data: &[u8], le| Command::new(0x80, 0xca, 0x9f, 0x7f, data, le).encode().unwrap().to_vec();
        assert_eq!(encode(&[], false), [0x80, 0xca, 0x9f, 0x7f]);
        assert_eq!(encode(&[], true), [0x80, 0xca, 0x9f, 0x7f, 0x00]);
        assert_eq!(encode(&[0x4f, 0x00], false), [0x80, 0xca, 0x9f, 0x7f, 0x02, 0x4f, 0x00]);
        assert_eq!(encode(&[0x4f, 0x00], true), [0x80, 0xca, 0x9f, 0x7f, 0x02, 0x4f, 0x00, 0x00]);
    }

    #[test]
    fn refuses_data_that_does_not_fit() {
        let command = Command::new(0x80, 0xe8, 0x00, 0x00, &[0; 256], false);
        assert_eq!(command.encode().unwrap_err(), Error::Malformed("command data longer than 255 bytes"));
    }
}
