//! The GlobalPlatform registry: what the card holds, read with GET STATUS
//! through a secure channel (GlobalPlatform 2.3.1, 11.4).

use iso7816::Card;

use crate::apdu::{
    CLA_GP, Command, SW_FUNCTION_NOT_SUPPORTED, SW_INCORRECT_P1_P2, SW_INS_NOT_SUPPORTED, SW_OK, SW_REFERENCE_NOT_FOUND,
    SW_WRONG_DATA, SW_WRONG_P1_P2,
};
use crate::error::{Error, Result};
use crate::info::{self, KeyInfo, Reported, Resources, TAG_CARD_RESOURCES, TAG_KEY_INFORMATION};
use crate::keys::StaticKeys;
use crate::scp::{self, Protocol, Session};
use crate::tlv;

const INS_GET_STATUS: u8 = 0xf2;
const SW_MORE_DATA: u16 = 0x6310;

const SCOPE_ISD: u8 = 0x80;
const SCOPE_APPLICATIONS: u8 = 0x40;
const SCOPE_LOAD_FILES: u8 = 0x20;
const SCOPE_LOAD_FILES_AND_MODULES: u8 = 0x10;

/// The life cycle of the card, as its Issuer Security Domain reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardLifeCycle {
    /// OP_READY: the card left the factory and its keys can be set.
    OpReady,
    /// INITIALIZED.
    Initialized,
    /// SECURED: the usual state of a card in use.
    Secured,
    /// CARD_LOCKED: only the security domain can be selected.
    Locked,
    /// TERMINATED: the card is unusable for good.
    Terminated,
    /// Another value.
    Other(u8),
}

impl CardLifeCycle {
    fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::OpReady,
            0x07 => Self::Initialized,
            0x0f => Self::Secured,
            0x7f => Self::Locked,
            0xff => Self::Terminated,
            other => Self::Other(other),
        }
    }
}

/// The privileges of an application (GlobalPlatform 2.3.1, table 6-1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Privileges(pub [u8; 3]);

impl Privileges {
    /// Whether the application is a security domain.
    pub fn security_domain(self) -> bool {
        self.0[0] & 0x80 != 0
    }

    /// Whether the application is selected when the card is reset (the
    /// Card Reset privilege, "default selected" in GlobalPlatform 2.1).
    pub fn card_reset(self) -> bool {
        self.0[0] & 0x04 != 0
    }
}

/// An application or a supplementary security domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// Its AID.
    pub aid: Vec<u8>,
    /// Its life cycle state: 03 installed, 07 selectable, with bit 8 set
    /// when locked. Other bits are the application's own.
    pub life_cycle: u8,
    /// Its privileges.
    pub privileges: Privileges,
    /// The executable load file it was installed from, if the card says.
    pub load_file: Option<Vec<u8>>,
}

impl Application {
    /// Whether the application is locked.
    pub fn locked(&self) -> bool {
        self.life_cycle & 0x80 != 0
    }
}

/// An executable load file: a Java Card package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadFile {
    /// Its AID.
    pub aid: Vec<u8>,
    /// Its life cycle state (01, loaded).
    pub life_cycle: u8,
    /// Its version, major and minor, if the card says.
    pub version: Option<(u8, u8)>,
    /// The AIDs of the applet classes it contains, if the card says.
    pub modules: Vec<Vec<u8>>,
}

/// What the registry lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    /// The card's life cycle, from the Issuer Security Domain's entry.
    pub card_life_cycle: Option<CardLifeCycle>,
    /// Applications and supplementary security domains, without the
    /// Issuer Security Domain.
    pub applications: Vec<Application>,
    /// Executable load files. On most cards this includes the Java Card
    /// API itself, in ROM, with its versions.
    pub load_files: Vec<LoadFile>,
}

impl Registry {
    /// The version of the package `aid` on the card, if it is listed.
    pub fn package_version(&self, aid: &[u8]) -> Option<(u8, u8)> {
        self.load_files.iter().find(|f| f.aid == aid).and_then(|f| f.version)
    }
}

/// What a secure channel reveals about the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminView {
    /// The protocol the card used.
    pub protocol: Protocol,
    /// The version of the key set that opened the channel.
    pub key_version: u8,
    /// The registry.
    pub registry: Registry,
    /// Free memory, if the card gives it.
    pub resources: Reported<Resources>,
    /// The keys of the security domain, if the card describes them.
    pub keys: Reported<Vec<KeyInfo>>,
}

/// Opens a secure channel with `keys` (one attempt, see [`scp::open`]),
/// then reads the registry, the free memory and the key information. It
/// writes nothing.
pub fn read_admin(card: &mut dyn Card, keys: &StaticKeys, scp02_i: Option<u8>) -> Result<AdminView> {
    let mut session = scp::open(card, keys, scp02_i)?;
    read_with(&mut session)
}

/// Reads the registry, free memory and key information through an open
/// channel.
pub fn read_with(session: &mut Session<'_>) -> Result<AdminView> {
    let registry = read_registry(session)?;
    let resources = info::answer(session.send(&info::get_data_command(CLA_GP, TAG_CARD_RESOURCES))?)?
        .parse(Resources::parse);
    let keys = info::answer(session.send(&info::get_data_command(CLA_GP, TAG_KEY_INFORMATION))?)?
        .parse(KeyInfo::parse_template);
    Ok(AdminView { protocol: session.protocol(), key_version: session.key_version(), registry, resources, keys })
}

/// Reads the whole registry.
pub fn read_registry(session: &mut Session<'_>) -> Result<Registry> {
    let mut registry = Registry::default();

    if let Some(entries) = get_status(session, SCOPE_ISD)? {
        registry.card_life_cycle = entries.first().map(|e| CardLifeCycle::from_code(e.life_cycle));
    }
    if let Some(entries) = get_status(session, SCOPE_APPLICATIONS)? {
        registry.applications = entries
            .into_iter()
            .map(|e| Application { aid: e.aid, life_cycle: e.life_cycle, privileges: e.privileges, load_file: e.load_file })
            .collect();
    }
    let load_files = match get_status(session, SCOPE_LOAD_FILES_AND_MODULES)? {
        Some(entries) => Some(entries),
        None => get_status(session, SCOPE_LOAD_FILES)?,
    };
    registry.load_files = load_files
        .unwrap_or_default()
        .into_iter()
        .map(|e| LoadFile { aid: e.aid, life_cycle: e.life_cycle, version: e.version, modules: e.modules })
        .collect();
    Ok(registry)
}

/// One entry of GET STATUS, whatever its scope.
#[derive(Debug, Default)]
struct Entry {
    aid: Vec<u8>,
    life_cycle: u8,
    privileges: Privileges,
    load_file: Option<Vec<u8>>,
    version: Option<(u8, u8)>,
    modules: Vec<Vec<u8>>,
}

/// GET STATUS for one scope: in the tagged format, or the older one if
/// the card does not know it. `None` if the card supports neither for
/// this scope.
fn get_status(session: &mut Session<'_>, scope: u8) -> Result<Option<Vec<Entry>>> {
    match get_status_in(session, scope, Format::Tagged)? {
        Some(entries) => Ok(Some(entries)),
        None => get_status_in(session, scope, Format::Legacy),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Tagged,
    Legacy,
}

fn get_status_in(session: &mut Session<'_>, scope: u8, format: Format) -> Result<Option<Vec<Entry>>> {
    let mut entries = Vec::new();
    let mut next = false;
    // A card that keeps answering 6310 would never end; no real registry
    // needs more than this many pages.
    for _ in 0..64 {
        let p2 = match format {
            Format::Tagged => 0x02,
            Format::Legacy => 0x00,
        } | u8::from(next);
        let response = session.send(&Command::new(CLA_GP, INS_GET_STATUS, scope, p2, &[0x4f, 0x00], true))?;
        match response.sw {
            SW_OK | SW_MORE_DATA => {
                let page = match format {
                    Format::Tagged => parse_tagged(&response.data)?,
                    Format::Legacy => parse_legacy(&response.data, scope)?,
                };
                entries.extend(page);
                if response.sw == SW_OK {
                    return Ok(Some(entries));
                }
                next = true;
            }
            // Nothing in this scope.
            SW_REFERENCE_NOT_FOUND if !next => return Ok(Some(entries)),
            SW_INCORRECT_P1_P2 | SW_WRONG_P1_P2 | SW_FUNCTION_NOT_SUPPORTED | SW_WRONG_DATA | SW_INS_NOT_SUPPORTED
                if !next =>
            {
                return Ok(None);
            }
            sw => return Err(Error::StatusWord(sw)),
        }
    }
    Err(Error::Malformed("GET STATUS never ends"))
}

fn parse_tagged(data: &[u8]) -> Result<Vec<Entry>> {
    tlv::find_all(data, 0xe3)?
        .into_iter()
        .map(|template| {
            let mut entry = Entry::default();
            for object in tlv::parse(template)? {
                match object.tag {
                    0x4f => entry.aid = object.value.to_vec(),
                    0x9f70 => entry.life_cycle = *object.value.first().ok_or(Error::Malformed("empty life cycle"))?,
                    0xc5 => {
                        for (slot, byte) in entry.privileges.0.iter_mut().zip(object.value) {
                            *slot = *byte;
                        }
                    }
                    0xc4 => entry.load_file = Some(object.value.to_vec()),
                    0xce => {
                        if let [major, minor, ..] = object.value {
                            entry.version = Some((*major, *minor));
                        }
                    }
                    0x84 => entry.modules.push(object.value.to_vec()),
                    _ => {}
                }
            }
            if entry.aid.is_empty() {
                return Err(Error::Malformed("registry entry without AID"));
            }
            Ok(entry)
        })
        .collect()
}

fn parse_legacy(mut data: &[u8], scope: u8) -> Result<Vec<Entry>> {
    let malformed = || Error::Malformed("truncated registry entry");
    let mut entries = Vec::new();
    while !data.is_empty() {
        let (&length, rest) = data.split_first().ok_or_else(malformed)?;
        let length = usize::from(length);
        if rest.len() < length + 2 {
            return Err(malformed());
        }
        let mut entry = Entry { aid: rest[..length].to_vec(), life_cycle: rest[length], ..Entry::default() };
        entry.privileges.0[0] = rest[length + 1];
        data = &rest[length + 2..];
        if scope == SCOPE_LOAD_FILES_AND_MODULES {
            let (&count, rest) = data.split_first().ok_or_else(malformed)?;
            data = rest;
            for _ in 0..count {
                let (&length, rest) = data.split_first().ok_or_else(malformed)?;
                let length = usize::from(length);
                if rest.len() < length {
                    return Err(malformed());
                }
                entry.modules.push(rest[..length].to_vec());
                data = &rest[length..];
            }
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeIsd;

    #[test]
    fn parses_legacy_entries() {
        let data = [0x05, 0xa0, 0x00, 0x00, 0x06, 0x47, 0x01, 0x00, 0x01, 0x08, 0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1];
        let entries = parse_legacy(&data, SCOPE_LOAD_FILES_AND_MODULES).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].aid, [0xa0, 0x00, 0x00, 0x06, 0x47]);
        assert_eq!(entries[0].modules, [vec![0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1]]);
        assert!(parse_legacy(&data[..10], SCOPE_LOAD_FILES_AND_MODULES).is_err());
    }

    #[test]
    fn reads_the_registry_across_pages() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        card.page_size = 2;
        let keys = FakeIsd::sample_keys();
        let view = read_admin(&mut card, &keys, None).unwrap();
        assert_eq!(view.registry.card_life_cycle, Some(CardLifeCycle::Secured));
        assert_eq!(view.registry.applications.len(), 2);
        assert!(view.registry.load_files.len() >= 5);
        assert_eq!(view.registry.package_version(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01]), Some((1, 6)));
        assert!(view.resources.given().is_some());
    }

    #[test]
    fn falls_back_to_the_legacy_format() {
        let mut card = FakeIsd::guarded().with_scp03(FakeIsd::sample_registry());
        card.tagged_status = false;
        let view = read_admin(&mut card, &FakeIsd::sample_keys(), None).unwrap();
        assert_eq!(view.registry.applications.len(), 2);
        assert_eq!(view.registry.load_files.iter().find(|f| f.aid.len() == 5).unwrap().modules.len(), 1);
    }
}
