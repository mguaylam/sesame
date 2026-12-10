//! Command and response APDUs (ISO 7816-4, section 5).

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// A card that answers APDUs, inside one transaction.
pub trait Card {
    /// Sends a command APDU and returns the whole response, after following
    /// `61xx` with GET RESPONSE.
    ///
    /// Implementations must not log `apdu` or the response data: both can
    /// carry PINs.
    fn transmit(&mut self, apdu: &[u8]) -> Result<Response>;
}

/// A response APDU.
pub struct Response {
    /// The response data, wiped when dropped.
    pub data: Zeroizing<Vec<u8>>,
    /// The status word.
    pub sw: u16,
}

impl Response {
    /// Whether the status word is `9000`.
    pub fn is_ok(&self) -> bool {
        self.sw == SW_OK
    }

    /// The data if the status word is `9000`, the status word as an error
    /// otherwise.
    pub fn ok(self) -> Result<Zeroizing<Vec<u8>>> {
        if self.is_ok() { Ok(self.data) } else { Err(Error::StatusWord(self.sw)) }
    }
}

pub(crate) const SW_OK: u16 = 0x9000;
pub(crate) const SW_SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
pub(crate) const SW_AUTHENTICATION_BLOCKED: u16 = 0x6983;
pub(crate) const SW_FILE_NOT_FOUND: u16 = 0x6a82;
pub(crate) const SW_REFERENCE_NOT_FOUND: u16 = 0x6a88;
pub(crate) const SW_INS_NOT_SUPPORTED: u16 = 0x6d00;
pub(crate) const SW_CLA_NOT_SUPPORTED: u16 = 0x6e00;

/// The number of further attempts in a `63Cx` status word.
pub(crate) fn retries_in(sw: u16) -> Option<u8> {
    (sw & 0xfff0 == 0x63c0).then_some((sw & 0x0f) as u8)
}

/// Builds a short command APDU. The buffer is wiped when dropped, since
/// the data may be a PIN.
pub(crate) fn command(ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Zeroizing<Vec<u8>> {
    assert!(data.len() <= 255, "short APDUs carry at most 255 bytes");
    let mut apdu = Zeroizing::new(Vec::with_capacity(6 + data.len()));
    apdu.extend_from_slice(&[0x00, ins, p1, p2]);
    if !data.is_empty() {
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(data);
    }
    if let Some(le) = le {
        apdu.push(le);
    }
    apdu
}

/// Sends a command and logs only its instruction and status word.
pub(crate) fn send(card: &mut dyn Card, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Result<Response> {
    let response = card.transmit(&command(ins, p1, p2, data, le))?;
    log::debug!("INS {ins:02X} P1 {p1:02X} P2 {p2:02X}: SW {:04X}", response.sw);
    Ok(response)
}

/// Selects an application by AID. A missing application is
/// [`Error::NotPresent`].
pub(crate) fn select(card: &mut dyn Card, aid: &[u8]) -> Result<()> {
    let response = send(card, 0xa4, 0x04, 0x00, aid, Some(0x00))?;
    match response.sw {
        SW_OK => Ok(()),
        SW_FILE_NOT_FOUND => Err(Error::NotPresent),
        // A Java Card hands a SELECT for an AID no applet has to the applet
        // already selected, which may not know SELECT at all.
        SW_INS_NOT_SUPPORTED | SW_CLA_NOT_SUPPORTED => Err(Error::NotPresent),
        sw => Err(Error::StatusWord(sw)),
    }
}

/// GET DATA for a simple tag.
pub(crate) fn get_data(card: &mut dyn Card, tag: u16) -> Result<Response> {
    let [p1, p2] = tag.to_be_bytes();
    send(card, 0xca, p1, p2, &[], Some(0x00))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_short_apdus() {
        assert_eq!(*command(0x20, 0x00, 0x81, &[], None), [0x00, 0x20, 0x00, 0x81]);
        assert_eq!(*command(0xca, 0x00, 0xc4, &[], Some(0)), [0x00, 0xca, 0x00, 0xc4, 0x00]);
        assert_eq!(*command(0x20, 0x00, 0x81, b"123456", None), [0x00, 0x20, 0x00, 0x81, 6, b'1', b'2', b'3', b'4', b'5', b'6']);
    }

    struct Answers(u16);

    impl Card for Answers {
        fn transmit(&mut self, _apdu: &[u8]) -> Result<Response> {
            Ok(Response { data: Zeroizing::new(Vec::new()), sw: self.0 })
        }
    }

    #[test]
    fn a_missing_application_is_not_present_whoever_answers() {
        for sw in [0x6a82, 0x6d00, 0x6e00] {
            assert_eq!(select(&mut Answers(sw), &[0xa0]).unwrap_err(), Error::NotPresent);
        }
        assert_eq!(select(&mut Answers(0x6985), &[0xa0]).unwrap_err(), Error::StatusWord(0x6985));
        select(&mut Answers(0x9000), &[0xa0]).unwrap();
    }

    #[test]
    fn reads_retry_counters() {
        assert_eq!(retries_in(0x63c2), Some(2));
        assert_eq!(retries_in(0x63c0), Some(0));
        assert_eq!(retries_in(0x6982), None);
    }
}
