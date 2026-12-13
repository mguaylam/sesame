//! What a security domain tells before any authentication: its AID and
//! the data objects it lets anyone read.
//!
//! Cards differ widely here. Many give their production data (CPLC) and
//! nothing else until a secure channel is open; others also describe
//! their keys, protocols and free memory. Each item is [`Reported`], so
//! that what a card does not say is never filled in.

use iso7816::Card;
use zeroize::Zeroizing;

use crate::apdu::{
    self, CLA_GP, CLA_ISO, Command, INS_GET_DATA, INS_SELECT, SW_CARD_LOCKED, SW_CONDITIONS_NOT_SATISFIED, SW_OK,
    SW_SECURITY_STATUS_NOT_SATISFIED,
};
use crate::error::{Error, Result};
use crate::tlv;

/// The AID of the Issuer Security Domain in GlobalPlatform cards.
pub const ISD_AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00];
/// The AID older Open Platform cards use for their card manager.
pub const OPEN_PLATFORM_AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00];

const TAG_CPLC: u16 = 0x9f7f;
const TAG_CARD_DATA: u16 = 0x0066;
pub(crate) const TAG_KEY_INFORMATION: u16 = 0x00e0;
pub(crate) const TAG_CARD_RESOURCES: u16 = 0xff21;

/// What a card said about one piece of information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reported<T> {
    /// The card gave it.
    Given(T),
    /// The card refused to give it in the current state: it may give it
    /// once a secure channel is open.
    Refused,
    /// The card does not give it, or gave something that cannot be read.
    NotGiven,
}

impl<T> Reported<T> {
    /// The value, if the card gave it.
    pub fn given(&self) -> Option<&T> {
        match self {
            Self::Given(value) => Some(value),
            Self::Refused | Self::NotGiven => None,
        }
    }

    /// Turns the value, if any, into another.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Reported<U> {
        match self {
            Self::Given(value) => Reported::Given(f(value)),
            Self::Refused => Reported::Refused,
            Self::NotGiven => Reported::NotGiven,
        }
    }

    /// Prefers `self` if it is given, `other` otherwise.
    pub fn or(self, other: Self) -> Self {
        match self {
            Self::Given(_) => self,
            _ => other,
        }
    }
}

/// What the security domain reports before authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardInfo {
    /// The AID of the security domain that answered.
    pub isd: Vec<u8>,
    /// Whether the card says it is locked: only its security domain can
    /// then be selected.
    pub locked: bool,
    /// The production data of the chip and its operating system.
    pub cplc: Reported<Cplc>,
    /// The GlobalPlatform version, secure channel protocols and Java Card
    /// version the card announces.
    pub recognition: Reported<Recognition>,
    /// The keys of the security domain: versions, types and lengths, never
    /// the values.
    pub keys: Reported<Vec<KeyInfo>>,
    /// Free memory and the number of applications.
    pub resources: Reported<Resources>,
}

/// The parts of the Card Production Life Cycle data (GlobalPlatform 2.3.1,
/// table H-5) that describe the hardware and software.
///
/// The IC serial number and the personalization records are left out on
/// purpose: they identify one card and nothing here needs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cplc {
    /// Who made the chip.
    pub ic_fabricator: u16,
    /// The chip model, as its maker numbers it.
    pub ic_type: u16,
    /// The operating system, as its maker numbers it.
    pub os_id: u16,
    /// When the operating system was released: year digit, day of year.
    pub os_release_date: u16,
    /// The operating system release, as its maker numbers it.
    pub os_release_level: u16,
}

impl Cplc {
    fn parse(data: &[u8]) -> Option<Self> {
        let data = tlv::unwrap(data, u32::from(TAG_CPLC));
        if data.len() < 10 {
            return None;
        }
        let word = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
        Some(Self {
            ic_fabricator: word(0),
            ic_type: word(2),
            os_id: word(4),
            os_release_date: word(6),
            os_release_level: word(8),
        })
    }

    /// The name of the chip maker, for the codes known to be stable.
    pub fn fabricator_name(&self) -> Option<&'static str> {
        match self.ic_fabricator {
            0x4790 => Some("NXP"),
            0x4090 => Some("Infineon"),
            _ => None,
        }
    }
}

/// The Card Recognition Data (GlobalPlatform 2.3.1, annex H.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recognition {
    /// The GlobalPlatform version, such as `[2, 3, 1]`.
    pub gp_version: Option<Vec<u32>>,
    /// The secure channel protocols, with their `i` parameter.
    pub protocols: Vec<ProtocolOption>,
    /// The major Java Card version, from the chip details, if given in
    /// the usual form.
    pub java_card: Option<u32>,
}

/// A secure channel protocol a card announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolOption {
    /// `02` for SCP02, `03` for SCP03.
    pub scp: u8,
    /// The implementation options of the protocol.
    pub i: u8,
}

/// 1.2.840.114283, the GlobalPlatform OID arc.
const GP_ARC: [u32; 4] = [1, 2, 840, 114_283];
/// 1.3.6.1.4.1.42.2.110.1, under which cards give their Java Card version.
const JAVA_CARD_ARC: [u32; 10] = [1, 3, 6, 1, 4, 1, 42, 2, 110, 1];

impl Recognition {
    fn parse(data: &[u8]) -> Option<Self> {
        let data = tlv::unwrap(data, u32::from(TAG_CARD_DATA));
        let template = tlv::find(data, 0x73).ok()??;
        let mut recognition = Self::default();
        for object in tlv::parse(template).ok()? {
            let Some(oid) = tlv::find(object.value, 0x06).ok().flatten().and_then(decode_oid) else { continue };
            let gp = oid.strip_prefix(&GP_ARC[..]);
            match (object.tag, gp) {
                (0x60, Some([2, version @ ..])) if !version.is_empty() => {
                    recognition.gp_version = Some(version.to_vec());
                }
                (0x64, Some([4, scp, i, ..])) => {
                    if let (Ok(scp), Ok(i)) = (u8::try_from(*scp), u8::try_from(*i)) {
                        recognition.protocols.push(ProtocolOption { scp, i });
                    }
                }
                (0x66, None) => {
                    if let Some([major, ..]) = oid.strip_prefix(&JAVA_CARD_ARC[..]) {
                        recognition.java_card = Some(*major);
                    }
                }
                _ => {}
            }
        }
        Some(recognition)
    }
}

/// Decodes the content of an OBJECT IDENTIFIER into its arcs.
fn decode_oid(bytes: &[u8]) -> Option<Vec<u32>> {
    let mut arcs = Vec::new();
    let mut value: u32 = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        value = value.checked_mul(128)? | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.extend_from_slice(&[first, value - 40 * first]);
            } else {
                arcs.push(value);
            }
            value = 0;
        } else if index == bytes.len() - 1 {
            return None;
        }
    }
    (!arcs.is_empty()).then_some(arcs)
}

/// One key of the security domain, as the Key Information Template
/// describes it (GlobalPlatform 2.3.1, 11.3.3.1). The value never leaves
/// the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The key identifier: 1, 2 and 3 for the encryption, MAC and data
    /// encryption keys of a secure channel key set.
    pub id: u8,
    /// The key version number of its set.
    pub version: u8,
    /// Its type and length; a key may have several components.
    pub components: Vec<KeyComponent>,
}

/// The type and length of a key component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyComponent {
    /// The algorithm.
    pub kind: KeyKind,
    /// The length in bytes.
    pub length: u16,
}

/// The algorithm of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// DES, in practice triple DES (SCP02).
    Des,
    /// AES (SCP03).
    Aes,
    /// Another type, by its GlobalPlatform code.
    Other(u8),
}

impl KeyKind {
    fn from_code(code: u8) -> Self {
        match code {
            0x80 => Self::Des,
            0x88 => Self::Aes,
            other => Self::Other(other),
        }
    }
}

impl KeyInfo {
    pub(crate) fn parse_template(data: &[u8]) -> Option<Vec<Self>> {
        let data = tlv::unwrap(data, u32::from(TAG_KEY_INFORMATION));
        let entries = tlv::find_all(data, 0xc0).ok()?;
        entries.into_iter().map(Self::parse).collect()
    }

    fn parse(entry: &[u8]) -> Option<Self> {
        let [id, version, rest @ ..] = entry else { return None };
        let mut components = Vec::new();
        let mut rest = rest;
        while !rest.is_empty() {
            match rest {
                // Extended format: FF, two-byte type, two-byte length,
                // then usage and access data.
                [0xff, kind_high, kind_low, length_high, length_low, ..] => {
                    let kind = if *kind_high == 0 { KeyKind::from_code(*kind_low) } else { KeyKind::Other(0xff) };
                    components.push(KeyComponent { kind, length: u16::from_be_bytes([*length_high, *length_low]) });
                    // The extended format carries more fields after the
                    // components; the types and lengths are all that is
                    // needed.
                    break;
                }
                [kind, length, after @ ..] => {
                    components.push(KeyComponent { kind: KeyKind::from_code(*kind), length: u16::from(*length) });
                    rest = after;
                }
                _ => return None,
            }
        }
        Some(Self { id: *id, version: *version, components })
    }
}

/// Free memory and applications, from the Extended Card Resources
/// Information (`FF21`, ETSI TS 102 226 and GlobalPlatform Amendment C).
/// Each field is `None` when the card leaves it out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resources {
    /// The number of installed applications.
    pub applications: Option<u32>,
    /// Free persistent memory (EEPROM or flash), in bytes.
    pub free_persistent: Option<u32>,
    /// Free transient memory (RAM), in bytes.
    pub free_transient: Option<u32>,
}

impl Resources {
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        let data = tlv::unwrap(data, u32::from(TAG_CARD_RESOURCES));
        let objects = tlv::parse(data).ok()?;
        let field = |tag| objects.iter().find(|o| o.tag == tag).and_then(|o| tlv::number(o.value));
        let resources = Self { applications: field(0x81), free_persistent: field(0x82), free_transient: field(0x83) };
        (resources != Self::default()).then_some(resources)
    }
}

/// Selects the Issuer Security Domain and reads what it lets anyone read.
///
/// Nothing here authenticates or writes, and no key is involved.
pub fn read_info(card: &mut dyn Card) -> Result<CardInfo> {
    let (isd, locked) = select_isd(card)?;
    Ok(CardInfo {
        isd,
        locked,
        cplc: get_data(card, CLA_GP, TAG_CPLC)?.parse(Cplc::parse),
        recognition: get_data(card, CLA_GP, TAG_CARD_DATA)?.parse(Recognition::parse),
        keys: get_data(card, CLA_GP, TAG_KEY_INFORMATION)?.parse(KeyInfo::parse_template),
        resources: get_data(card, CLA_GP, TAG_CARD_RESOURCES)?.parse(Resources::parse),
    })
}

/// Selects the Issuer Security Domain: first as the default application
/// (SELECT with no AID), then by its usual AIDs. Returns its AID and
/// whether the card is locked.
pub(crate) fn select_isd(card: &mut dyn Card) -> Result<(Vec<u8>, bool)> {
    let response = apdu::transmit(card, &Command::new(CLA_ISO, INS_SELECT, 0x04, 0x00, &[], true))?;
    if matches!(response.sw, SW_OK | SW_CARD_LOCKED)
        && let Some(aid) = fci_aid(&response.data)
        && is_security_domain(&response.data)
    {
        return Ok((aid, response.sw == SW_CARD_LOCKED));
    }
    for aid in [ISD_AID, OPEN_PLATFORM_AID] {
        let response = apdu::transmit(card, &Command::new(CLA_ISO, INS_SELECT, 0x04, 0x00, &aid, true))?;
        if matches!(response.sw, SW_OK | SW_CARD_LOCKED) {
            let aid = fci_aid(&response.data).unwrap_or_else(|| aid.to_vec());
            return Ok((aid, response.sw == SW_CARD_LOCKED));
        }
    }
    Err(Error::NoSecurityDomain)
}

/// The AID in a File Control Information template (`6F` / `84`).
fn fci_aid(fci: &[u8]) -> Option<Vec<u8>> {
    let template = tlv::find(fci, 0x6f).ok()??;
    tlv::find(template, 0x84).ok()?.map(<[u8]>::to_vec)
}

/// Whether an FCI describes a security domain: it carries Security Domain
/// Management Data (`73`) in its proprietary template (`A5`).
fn is_security_domain(fci: &[u8]) -> bool {
    let proprietary = tlv::find(fci, 0x6f).ok().flatten().and_then(|t| tlv::find(t, 0xa5).ok().flatten());
    proprietary.is_some_and(|p| tlv::find(p, 0x73).ok().flatten().is_some())
}

/// The answer to GET DATA, before it is interpreted.
pub(crate) enum Answer {
    Data(Zeroizing<Vec<u8>>),
    Refused,
    Absent,
}

impl Answer {
    pub(crate) fn parse<T>(self, parse: impl FnOnce(&[u8]) -> Option<T>) -> Reported<T> {
        match self {
            Self::Data(data) => match parse(&data) {
                Some(value) => Reported::Given(value),
                None => {
                    log::debug!("GET DATA returned data that cannot be read");
                    Reported::NotGiven
                }
            },
            Self::Refused => Reported::Refused,
            Self::Absent => Reported::NotGiven,
        }
    }
}

/// GET DATA for `tag`, in the clear.
pub(crate) fn get_data(card: &mut dyn Card, cla: u8, tag: u16) -> Result<Answer> {
    answer(apdu::transmit(card, &get_data_command(cla, tag))?)
}

/// The GET DATA command for `tag`.
pub(crate) fn get_data_command(cla: u8, tag: u16) -> Command {
    let [p1, p2] = tag.to_be_bytes();
    Command::new(cla, INS_GET_DATA, p1, p2, &[], true)
}

/// Sorts the answer to GET DATA.
pub(crate) fn answer(response: iso7816::Response) -> Result<Answer> {
    Ok(match response.sw {
        SW_OK if !response.data.is_empty() => Answer::Data(response.data),
        SW_OK => Answer::Absent,
        SW_SECURITY_STATUS_NOT_SATISFIED | SW_CONDITIONS_NOT_SATISFIED => Answer::Refused,
        sw if apdu::means_absent(sw) => Answer::Absent,
        sw => return Err(Error::StatusWord(sw)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeIsd, samples};

    #[test]
    fn reads_everything_a_generous_card_gives() {
        let mut card = FakeIsd::generous();
        let info = read_info(&mut card).unwrap();
        assert_eq!(info.isd, ISD_AID);
        assert!(!info.locked);
        let cplc = info.cplc.given().unwrap();
        assert_eq!(cplc.fabricator_name(), Some("NXP"));
        assert_eq!(cplc.os_id, 0xd321);
        let recognition = info.recognition.given().unwrap();
        assert_eq!(recognition.gp_version.as_deref(), Some(&[2, 3, 1][..]));
        assert_eq!(recognition.protocols, [ProtocolOption { scp: 3, i: 0x70 }]);
        assert_eq!(recognition.java_card, Some(3));
        let keys = info.keys.given().unwrap();
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0], KeyInfo { id: 1, version: 0x30, components: vec![KeyComponent { kind: KeyKind::Aes, length: 16 }] });
        assert_eq!(
            *info.resources.given().unwrap(),
            Resources { applications: Some(2), free_persistent: Some(123_772), free_transient: Some(1_321) }
        );
    }

    #[test]
    fn reports_what_a_guarded_card_refuses() {
        let mut card = FakeIsd::guarded();
        let info = read_info(&mut card).unwrap();
        assert!(info.cplc.given().is_some());
        assert_eq!(info.recognition, Reported::Refused);
        assert_eq!(info.keys, Reported::Refused);
        assert_eq!(info.resources, Reported::Refused);
    }

    #[test]
    fn says_not_given_for_unknown_data_and_unreadable_data() {
        let mut card = FakeIsd::guarded();
        card.data.insert(TAG_CARD_DATA, (vec![0x66, 0x02, 0x01, 0x02], 0x9000));
        card.data.insert(TAG_CARD_RESOURCES, (Vec::new(), 0x6a88));
        let info = read_info(&mut card).unwrap();
        assert_eq!(info.recognition, Reported::NotGiven);
        assert_eq!(info.resources, Reported::NotGiven);
    }

    #[test]
    fn finds_the_security_domain_by_aid_when_it_is_not_the_default() {
        let mut card = FakeIsd::guarded();
        card.default_selected = false;
        let info = read_info(&mut card).unwrap();
        assert_eq!(info.isd, ISD_AID);
        assert!(card.commands.iter().any(|c| c.ends_with(&[0x08, 0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00, 0x00])));
    }

    #[test]
    fn notices_a_locked_card() {
        let mut card = FakeIsd::guarded();
        card.locked = true;
        assert!(read_info(&mut card).unwrap().locked);
    }

    #[test]
    fn fails_without_a_security_domain() {
        let mut card = FakeIsd::guarded();
        card.default_selected = false;
        card.isd_aid = vec![0xa0, 0x00, 0x00, 0x00, 0x99];
        assert_eq!(read_info(&mut card).unwrap_err(), Error::NoSecurityDomain);
    }

    #[test]
    fn sends_nothing_but_select_and_get_data() {
        let mut card = FakeIsd::generous();
        read_info(&mut card).unwrap();
        assert!(card.commands.iter().all(|c| matches!(c[1], INS_SELECT | INS_GET_DATA)));
    }

    #[test]
    fn decodes_oids() {
        assert_eq!(decode_oid(&samples::GP_OID).unwrap(), GP_ARC);
        assert_eq!(decode_oid(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x6e, 0x01, 0x03]).unwrap(), [
            1, 3, 6, 1, 4, 1, 42, 2, 110, 1, 3
        ]);
        assert_eq!(decode_oid(&[0x2a, 0x86]), None);
    }

    #[test]
    fn reads_keys_in_the_extended_format() {
        let entry = [0x01, 0x02, 0xff, 0x00, 0x88, 0x00, 0x20, 0x01, 0x00];
        let key = KeyInfo::parse(&entry).unwrap();
        assert_eq!(key.components, [KeyComponent { kind: KeyKind::Aes, length: 32 }]);
    }
}
