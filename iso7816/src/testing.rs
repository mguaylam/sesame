//! In-memory OpenPGP and PIV applications for tests, written from the
//! specifications (and, for OpenPGP, matching SmartPGP's behaviour). The
//! app's demo mode uses them too, both on one [`FakeCard`].

use zeroize::Zeroizing;

use crate::apdu::{Card, Response};
use crate::error::Result;

/// Splits a short command APDU into its header and data.
fn parse(apdu: &[u8]) -> (u8, u8, u8, &[u8]) {
    let (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
    let data = match apdu.get(4) {
        // Lc followed by data, possibly with Le after it.
        Some(&lc) if apdu.len() > 5 => &apdu[5..5 + usize::from(lc)],
        _ => &[],
    };
    (ins, p1, p2, data)
}

fn reply(data: &[u8], sw: u16) -> Result<Response> {
    Ok(Response { data: Zeroizing::new(data.to_vec()), sw })
}

pub struct FakeOpenPgp {
    pub present: bool,
    pub user: Vec<u8>,
    pub admin: Vec<u8>,
    pub user_tries: u8,
    pub admin_tries: u8,
    pub kdf: bool,
    pub force_signature_pin: bool,
    pub admin_validated: bool,
    /// Commands that checked a PIN.
    pub verifications: usize,
}

impl Default for FakeOpenPgp {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeOpenPgp {
    pub fn new() -> Self {
        Self {
            present: true,
            user: b"123456".to_vec(),
            admin: b"12345678".to_vec(),
            user_tries: 3,
            admin_tries: 3,
            kdf: false,
            force_signature_pin: true,
            admin_validated: false,
            verifications: 0,
        }
    }

    /// Checks `given` against a stored PIN, counting failures.
    fn check(stored: &[u8], tries: &mut u8, given: &[u8]) -> Result<(), u16> {
        if *tries == 0 {
            return Err(0x6983);
        }
        if given != stored {
            *tries -= 1;
            return Err(0x6982);
        }
        *tries = 3;
        Ok(())
    }
}

impl Card for FakeOpenPgp {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Response> {
        let (ins, p1, p2, data) = parse(apdu);
        match (ins, p1, p2) {
            (0xa4, 0x04, _) if !self.present => reply(&[], 0x6a82),
            (0xa4, 0x04, _) => reply(&[], 0x9000),
            (0xca, 0x00, 0x4f) => reply(
                &[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xff, 0xfe, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00],
                0x9000,
            ),
            (0xca, 0x00, 0xc4) => reply(&[u8::from(!self.force_signature_pin), 0x7f, 0x7f, 0x7f, self.user_tries, 0x00, self.admin_tries], 0x9000),
            (0xca, 0x00, 0xf9) => reply(if self.kdf { &[0x81, 0x01, 0x03] } else { &[0x81, 0x01, 0x00] }, 0x9000),
            (0x20, 0xff, _) => {
                if p2 == 0x83 {
                    self.admin_validated = false;
                }
                reply(&[], 0x9000)
            }
            (0x20, 0x00, 0x83) if !data.is_empty() => {
                self.verifications += 1;
                match Self::check(&self.admin, &mut self.admin_tries, data) {
                    Ok(()) => {
                        self.admin_validated = true;
                        reply(&[], 0x9000)
                    }
                    Err(sw) => reply(&[], sw),
                }
            }
            (0x24, 0x00, 0x81 | 0x83) => {
                self.verifications += 1;
                let (stored, tries) = if p2 == 0x81 {
                    (&mut self.user, &mut self.user_tries)
                } else {
                    (&mut self.admin, &mut self.admin_tries)
                };
                // Like SmartPGP, split old and new by the stored length.
                let (old, new) = data.split_at(stored.len().min(data.len()));
                if let Err(sw) = Self::check(stored, tries, old) {
                    return reply(&[], sw);
                }
                *stored = new.to_vec();
                if p2 == 0x83 {
                    // SmartPGP leaves the new admin PIN validated.
                    self.admin_validated = true;
                }
                reply(&[], 0x9000)
            }
            (0xda, 0x00, 0xc4) => {
                if !self.admin_validated {
                    return reply(&[], 0x6982);
                }
                match data {
                    [value @ (0x00 | 0x01)] => {
                        self.force_signature_pin = *value == 0x00;
                        reply(&[], 0x9000)
                    }
                    _ => reply(&[], 0x6a80),
                }
            }
            (0x2c, 0x02, 0x81) => {
                if !self.admin_validated {
                    return reply(&[], 0x6982);
                }
                self.user = data.to_vec();
                self.user_tries = 3;
                reply(&[], 0x9000)
            }
            _ => reply(&[], 0x6d00),
        }
    }
}

pub struct FakePiv {
    pub pin: Vec<u8>,
    pub puk: Vec<u8>,
    pub pin_tries: u8,
    pub puk_tries: u8,
    /// Every command received.
    pub commands: usize,
}

impl Default for FakePiv {
    fn default() -> Self {
        Self::new()
    }
}

impl FakePiv {
    pub fn new() -> Self {
        Self { pin: b"123456".to_vec(), puk: b"12345678".to_vec(), pin_tries: 3, puk_tries: 3, commands: 0 }
    }

    fn unpad(padded: &[u8]) -> Vec<u8> {
        let end = padded.iter().position(|&b| b == 0xff).unwrap_or(padded.len());
        padded[..end].to_vec()
    }

    fn check(stored: &[u8], tries: &mut u8, given: &[u8]) -> Result<(), u16> {
        if *tries == 0 {
            return Err(0x6983);
        }
        if Self::unpad(given) != stored {
            *tries -= 1;
            return Err(if *tries == 0 { 0x6983 } else { 0x63c0 | u16::from(*tries) });
        }
        *tries = 3;
        Ok(())
    }
}

impl Card for FakePiv {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Response> {
        self.commands += 1;
        let (ins, p1, p2, data) = parse(apdu);
        match (ins, p1, p2) {
            (0xa4, 0x04, _) => reply(&[], 0x9000),
            (0x20, 0x00, 0x80) if data.is_empty() => {
                reply(&[], if self.pin_tries == 0 { 0x6983 } else { 0x63c0 | u16::from(self.pin_tries) })
            }
            (0x20, 0xff, 0x80) => reply(&[], 0x9000),
            (0x24, 0x00, 0x80 | 0x81) if data.len() == 16 => {
                let (stored, tries) =
                    if p2 == 0x80 { (&mut self.pin, &mut self.pin_tries) } else { (&mut self.puk, &mut self.puk_tries) };
                if let Err(sw) = Self::check(stored, tries, &data[..8]) {
                    return reply(&[], sw);
                }
                *stored = Self::unpad(&data[8..]);
                reply(&[], 0x9000)
            }
            (0x2c, 0x00, 0x80) if data.len() == 16 => {
                if let Err(sw) = Self::check(&self.puk, &mut self.puk_tries, &data[..8]) {
                    return reply(&[], sw);
                }
                self.pin = Self::unpad(&data[8..]);
                self.pin_tries = 3;
                reply(&[], 0x9000)
            }
            _ => reply(&[], 0x6d00),
        }
    }
}

/// A card with both applications, which a SELECT switches between, as a
/// Java Card does.
#[derive(Default)]
pub struct FakeCard {
    pub openpgp: FakeOpenPgp,
    pub piv: FakePiv,
    selected: Option<Selected>,
}

#[derive(Clone, Copy)]
enum Selected {
    OpenPgp,
    Piv,
}

impl Card for FakeCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Response> {
        let (ins, p1, _, data) = parse(apdu);
        if (ins, p1) == (0xa4, 0x04) {
            self.selected = if data.starts_with(&[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01]) {
                Some(Selected::OpenPgp)
            } else if data.starts_with(&[0xa0, 0x00, 0x00, 0x03, 0x08]) {
                Some(Selected::Piv)
            } else {
                return reply(&[], 0x6a82);
            };
        }
        match self.selected {
            Some(Selected::OpenPgp) => self.openpgp.transmit(apdu),
            Some(Selected::Piv) => self.piv.transmit(apdu),
            None => reply(&[], 0x6d00),
        }
    }
}
