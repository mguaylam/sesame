//! An in-memory Issuer Security Domain for tests, written from the
//! GlobalPlatform Card Specification. The app's demo mode uses it too.

use std::collections::HashMap;

use iso7816::{Card, Response};
use zeroize::Zeroizing;

use crate::info::ISD_AID;
use crate::tlv;

/// Sample data objects, as a JCOP-like card would give them.
pub mod samples {
    use crate::tlv::encode;

    /// 1.2.840.114283.1, Card Recognition Data.
    pub const GP_OID: [u8; 6] = [0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b];

    fn oid(tag: u32, arcs: &[u8]) -> Vec<u8> {
        encode(tag, &encode(0x06, arcs))
    }

    fn gp_oid(tag: u32, rest: &[u8]) -> Vec<u8> {
        oid(tag, &[&GP_OID[..], rest].concat())
    }

    /// CPLC of an NXP chip; the serial and personalization fields are
    /// zeros.
    pub fn cplc() -> Vec<u8> {
        let mut value = vec![0x47, 0x90, 0x51, 0x75, 0xd3, 0x21, 0x63, 0x51, 0x04, 0x00];
        value.resize(42, 0x00);
        encode(0x9f7f, &value)
    }

    /// Card Recognition Data for GlobalPlatform 2.3.1, SCP03 with
    /// `i` = 70 and Java Card 3.
    pub fn card_data() -> Vec<u8> {
        let template = [
            encode(0x06, &[&GP_OID[..], &[0x01]].concat()),
            gp_oid(0x60, &[0x02, 0x02, 0x03, 0x01]),
            gp_oid(0x63, &[0x03]),
            gp_oid(0x64, &[0x04, 0x03, 0x70]),
            oid(0x66, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x6e, 0x01, 0x03]),
        ]
        .concat();
        encode(0x66, &encode(0x73, &template))
    }

    /// Three AES-128 keys of version 30.
    pub fn key_information() -> Vec<u8> {
        let keys: Vec<u8> = (1..=3).flat_map(|id| encode(0xc0, &[id, 0x30, 0x88, 0x10])).collect();
        encode(0xe0, &keys)
    }

    /// Two applications, 123 772 bytes of persistent memory and 1 321
    /// bytes of RAM free.
    pub fn card_resources() -> Vec<u8> {
        let fields = [encode(0x81, &[0x02]), encode(0x82, &[0x01, 0xe3, 0x7c]), encode(0x83, &[0x05, 0x29])].concat();
        encode(0xff21, &fields)
    }
}

/// An Issuer Security Domain.
pub struct FakeIsd {
    pub isd_aid: Vec<u8>,
    /// Whether a SELECT without AID reaches the security domain.
    pub default_selected: bool,
    /// Whether the card is locked.
    pub locked: bool,
    /// The answer to GET DATA for each tag: data and status word. Tags
    /// not listed answer 6A88.
    pub data: HashMap<u16, (Vec<u8>, u16)>,
    /// Every command received.
    pub commands: Vec<Vec<u8>>,
}

impl FakeIsd {
    /// A card that lets anyone read its recognition data, keys and free
    /// memory.
    pub fn generous() -> Self {
        let data = HashMap::from([
            (0x9f7f, (samples::cplc(), 0x9000)),
            (0x0066, (samples::card_data(), 0x9000)),
            (0x00e0, (samples::key_information(), 0x9000)),
            (0xff21, (samples::card_resources(), 0x9000)),
        ]);
        Self { isd_aid: ISD_AID.to_vec(), default_selected: true, locked: false, data, commands: Vec::new() }
    }

    /// A card that gives its CPLC and refuses everything else until a
    /// secure channel is open.
    pub fn guarded() -> Self {
        let mut card = Self::generous();
        for tag in [0x0066, 0x00e0, 0xff21] {
            card.data.insert(tag, (Vec::new(), 0x6982));
        }
        card
    }

    fn fci(&self) -> Vec<u8> {
        let management = tlv::encode(0x73, &tlv::encode(0x06, &[&samples::GP_OID[..], &[0x01]].concat()));
        let proprietary = tlv::encode(0xa5, &[management, tlv::encode(0x9f65, &[0xff])].concat());
        tlv::encode(0x6f, &[tlv::encode(0x84, &self.isd_aid), proprietary].concat())
    }

    fn selected(&self) -> u16 {
        if self.locked { 0x6283 } else { 0x9000 }
    }
}

fn reply(data: &[u8], sw: u16) -> iso7816::Result<Response> {
    Ok(Response { data: Zeroizing::new(data.to_vec()), sw })
}

/// Splits a short command APDU into its header and data.
pub(crate) fn split(apdu: &[u8]) -> (u8, u8, u8, u8, &[u8]) {
    let data = match apdu.get(4) {
        Some(&lc) if apdu.len() > 5 => &apdu[5..(5 + usize::from(lc)).min(apdu.len())],
        _ => &[],
    };
    (apdu[0], apdu[1], apdu[2], apdu[3], data)
}

impl Card for FakeIsd {
    fn transmit(&mut self, apdu: &[u8]) -> iso7816::Result<Response> {
        self.commands.push(apdu.to_vec());
        let (_, ins, p1, p2, data) = split(apdu);
        match (ins, p1) {
            (0xa4, 0x04) if data.is_empty() && self.default_selected => reply(&self.fci(), self.selected()),
            (0xa4, 0x04) if data == self.isd_aid => reply(&self.fci(), self.selected()),
            (0xa4, 0x04) => reply(&[], 0x6a82),
            (0xca, _) => {
                let (data, sw) = self.data.get(&u16::from_be_bytes([p1, p2])).cloned().unwrap_or((Vec::new(), 0x6a88));
                reply(&data, sw)
            }
            _ => reply(&[], 0x6d00),
        }
    }
}
