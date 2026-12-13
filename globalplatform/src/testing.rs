//! An in-memory Issuer Security Domain for tests, written from the
//! GlobalPlatform Card Specification. The app's demo mode uses it too.

use std::collections::HashMap;

use iso7816::{Card, Response};
use zeroize::Zeroizing;

use crate::crypto;
use crate::info::ISD_AID;
use crate::keys::StaticKeys;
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
        card_resources_with(123_772)
    }

    /// Card resources with this much free persistent memory.
    pub fn card_resources_with(free_persistent: u32) -> Vec<u8> {
        let free = &free_persistent.to_be_bytes()[1..];
        let fields = [encode(0x81, &[0x02]), encode(0x82, free), encode(0x83, &[0x05, 0x29])].concat();
        encode(0xff21, &fields)
    }
}

/// The keys of a fake card's secure channel, and how it uses them.
#[derive(Clone)]
pub struct FakeScp {
    /// 2 or 3.
    pub scp: u8,
    pub i: u8,
    pub enc: Vec<u8>,
    pub mac: Vec<u8>,
    pub dek: Vec<u8>,
    pub version: u8,
    /// The SCP02 sequence counter.
    pub sequence: u16,
}

/// One registry entry of a fake card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEntry {
    /// 80 for the ISD, 40 for applications, 20 for load files.
    pub scope: u8,
    pub aid: Vec<u8>,
    pub life_cycle: u8,
    pub privileges: u8,
    pub load_file: Option<Vec<u8>>,
    pub version: Option<(u8, u8)>,
    pub modules: Vec<Vec<u8>>,
}

impl FakeEntry {
    pub fn application(aid: &[u8], load_file: &[u8], privileges: u8) -> Self {
        Self {
            scope: 0x40,
            aid: aid.to_vec(),
            life_cycle: 0x07,
            privileges,
            load_file: Some(load_file.to_vec()),
            version: None,
            modules: Vec::new(),
        }
    }

    pub fn load_file(aid: &[u8], version: (u8, u8), modules: &[&[u8]]) -> Self {
        Self {
            scope: 0x20,
            aid: aid.to_vec(),
            life_cycle: 0x01,
            privileges: 0x00,
            load_file: None,
            version: Some(version),
            modules: modules.iter().map(|m| m.to_vec()).collect(),
        }
    }
}

/// The state of a secure channel between INITIALIZE UPDATE and its end.
struct Channel {
    enc: Vec<u8>,
    mac: Vec<u8>,
    /// The session DEK (SCP02) or the static one (SCP03).
    dek: Vec<u8>,
    host_cryptogram: Vec<u8>,
    authenticated: bool,
    /// SCP02: last C-MAC. SCP03: MAC chaining value.
    chain: Vec<u8>,
    counter: u128,
}

/// An Issuer Security Domain.
pub struct FakeIsd {
    pub isd_aid: Vec<u8>,
    /// Whether a SELECT without AID reaches the security domain.
    pub default_selected: bool,
    /// Whether the card is locked.
    pub locked: bool,
    /// The answer to GET DATA outside a secure channel for each tag: data
    /// and status word. Tags not listed answer 6A88.
    pub data: HashMap<u16, (Vec<u8>, u16)>,
    /// What GET DATA answers inside a secure channel.
    pub unlocked_data: HashMap<u16, (Vec<u8>, u16)>,
    /// The secure channel keys, if the card can open one.
    pub scp: Option<FakeScp>,
    /// The registry, ISD first.
    pub registry: Vec<FakeEntry>,
    /// How many entries GET STATUS returns at a time.
    pub page_size: usize,
    /// Whether GET STATUS knows the tagged format (P2 = 02).
    pub tagged_status: bool,
    /// How many INITIALIZE UPDATE commands arrived.
    pub initialize_updates: usize,
    /// How many EXTERNAL AUTHENTICATE commands arrived.
    pub external_authentications: usize,
    /// How many of them failed.
    pub failed_authentications: usize,
    /// Every command received.
    pub commands: Vec<Vec<u8>>,
    /// Every command received in a secure channel, unwrapped.
    pub plain_commands: Vec<Vec<u8>>,
    /// Free persistent memory, reported inside a secure channel and
    /// lowered by installations.
    pub free_persistent: u32,
    /// The status word INSTALL [for install] answers instead of 9000.
    pub refuse_install: Option<u16>,
    /// A LOAD block, by number, answered with this status word.
    pub refuse_load_block: Option<(u8, u16)>,
    /// The status word PUT KEY answers instead of 9000.
    pub refuse_put_key: Option<u16>,
    /// Whether PUT KEY stores a MAC key other than the one sent, while
    /// answering the check values of what was sent.
    pub garble_put_key: bool,
    channel: Option<Channel>,
    status_cursor: usize,
    /// The package being loaded and the blocks received.
    loading: Option<(Vec<u8>, Vec<u8>)>,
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
        Self {
            isd_aid: ISD_AID.to_vec(),
            default_selected: true,
            locked: false,
            unlocked_data: data.clone(),
            data,
            scp: None,
            registry: Vec::new(),
            page_size: 16,
            tagged_status: true,
            initialize_updates: 0,
            external_authentications: 0,
            failed_authentications: 0,
            commands: Vec::new(),
            plain_commands: Vec::new(),
            channel: None,
            free_persistent: 123_772,
            refuse_install: None,
            refuse_load_block: None,
            refuse_put_key: None,
            garble_put_key: false,
            status_cursor: 0,
            loading: None,
        }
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

    /// The keys of [`FakeIsd::sample_keys`]: three different keys, so
    /// that using one for another shows.
    pub fn sample_key_bytes() -> [Vec<u8>; 3] {
        [(0x40..0x50).collect(), (0x50..0x60).collect(), (0x60..0x70).collect()]
    }

    /// The keys the sample cards accept.
    pub fn sample_keys() -> StaticKeys {
        let [enc, mac, dek] = Self::sample_key_bytes();
        StaticKeys::new(&enc, &mac, &dek).expect("valid sample keys")
    }

    /// The same card, with SCP03 keys and `registry`.
    pub fn with_scp03(self, registry: Vec<FakeEntry>) -> Self {
        let [enc, mac, dek] = Self::sample_key_bytes();
        let scp = FakeScp { scp: 3, i: 0x70, enc, mac, dek, version: 0x30, sequence: 0 };
        Self { scp: Some(scp), registry, ..self }
    }

    /// The same card, with SCP02 keys and `registry`.
    pub fn with_scp02(self, registry: Vec<FakeEntry>) -> Self {
        let [enc, mac, dek] = Self::sample_key_bytes();
        let scp = FakeScp { scp: 2, i: 0x55, enc, mac, dek, version: 0x20, sequence: 0x002a };
        Self { scp: Some(scp), registry, ..self }
    }

    /// A registry with the Java Card API in ROM, FIDO2Applet and SmartPGP.
    pub fn sample_registry() -> Vec<FakeEntry> {
        let fido = [0xa0, 0x00, 0x00, 0x06, 0x47];
        let fido_applet = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];
        let pgp = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];
        let pgp_applet = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xaf, 0xaf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let pgp_instance =
            [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xaf, 0xaf, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00];
        vec![
            FakeEntry {
                scope: 0x80,
                aid: ISD_AID.to_vec(),
                life_cycle: 0x0f,
                privileges: 0x9e,
                load_file: None,
                version: None,
                modules: Vec::new(),
            },
            FakeEntry::application(&fido_applet, &fido, 0x04),
            FakeEntry::application(&pgp_instance, &pgp, 0x00),
            FakeEntry::load_file(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x00, 0x01], (1, 0), &[]),
            FakeEntry::load_file(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01], (1, 6), &[]),
            FakeEntry::load_file(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x02], (1, 6), &[]),
            FakeEntry::load_file(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x01], (1, 6), &[]),
            FakeEntry::load_file(&[0xa0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x09], (1, 0), &[]),
            FakeEntry::load_file(&fido, (0, 4), &[&fido_applet]),
            FakeEntry::load_file(&pgp, (1, 0), &[&pgp_applet]),
        ]
    }

    /// Whether a secure channel is open and authenticated.
    pub fn authenticated(&self) -> bool {
        self.channel.as_ref().is_some_and(|c| c.authenticated)
    }

    fn fci(&self) -> Vec<u8> {
        let management = tlv::encode(0x73, &tlv::encode(0x06, &[&samples::GP_OID[..], &[0x01]].concat()));
        let proprietary = tlv::encode(0xa5, &[management, tlv::encode(0x9f65, &[0xff])].concat());
        tlv::encode(0x6f, &[tlv::encode(0x84, &self.isd_aid), proprietary].concat())
    }

    fn selected(&self) -> u16 {
        if self.locked { 0x6283 } else { 0x9000 }
    }

    /// The card challenge, fixed so that tests are reproducible.
    const CARD_CHALLENGE: [u8; 8] = [0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8];

    fn initialize_update(&mut self, p1: u8, host_challenge: &[u8]) -> iso7816::Result<Response> {
        self.initialize_updates += 1;
        self.channel = None;
        let Some(scp) = self.scp.as_mut() else { return reply(&[], 0x6d00) };
        if p1 != 0 && p1 != scp.version {
            return reply(&[], 0x6a88);
        }
        let mut answer = vec![0x01; 10];
        answer.extend_from_slice(&[scp.version, scp.scp]);
        let channel = if scp.scp == 2 {
            let sequence = scp.sequence.to_be_bytes();
            scp.sequence += 1;
            let card_challenge = &Self::CARD_CHALLENGE[..6];
            let derive = |key: &[u8], constant: [u8; 2]| {
                let mut input = [0u8; 16];
                input[..2].copy_from_slice(&constant);
                input[2..4].copy_from_slice(&sequence);
                crypto::tdes_cbc_encrypt(key, &[0; 8], &input).to_vec()
            };
            let (enc, mac, dek) = (derive(&scp.enc, [0x01, 0x82]), derive(&scp.mac, [0x01, 0x01]), derive(&scp.dek, [0x01, 0x81]));
            let cryptogram = |data: Vec<u8>| crypto::tdes_mac(&enc, &crypto::pad80(&data, 8)).to_vec();
            let card_cryptogram = cryptogram([host_challenge, &sequence, card_challenge].concat());
            let host_cryptogram = cryptogram([&sequence, card_challenge, host_challenge].concat());
            answer.extend_from_slice(&sequence);
            answer.extend_from_slice(card_challenge);
            answer.extend_from_slice(&card_cryptogram);
            Channel { enc, mac, dek, host_cryptogram, authenticated: false, chain: vec![0; 8], counter: 0 }
        } else {
            let context = [host_challenge, &Self::CARD_CHALLENGE[..]].concat();
            let bits = (scp.enc.len() * 8) as u16;
            let enc = crypto::scp03_kdf(&scp.enc, 0x04, bits, &context).to_vec();
            let mac = crypto::scp03_kdf(&scp.mac, 0x06, bits, &context).to_vec();
            answer.push(scp.i);
            answer.extend_from_slice(&Self::CARD_CHALLENGE);
            answer.extend_from_slice(&crypto::scp03_kdf(&mac, 0x00, 64, &context));
            answer.extend_from_slice(&[0x00, 0x00, 0x2a]);
            let host_cryptogram = crypto::scp03_kdf(&mac, 0x01, 64, &context).to_vec();
            Channel { enc, mac, dek: scp.dek.clone(), host_cryptogram, authenticated: false, chain: vec![0; 16], counter: 0 }
        };
        self.channel = Some(channel);
        reply(&answer, 0x9000)
    }

    /// Checks the MAC of a protected command and returns its data, in the
    /// clear. `None` if the MAC is wrong.
    fn unwrap(&mut self, apdu: &[u8]) -> Option<Vec<u8>> {
        let scp = self.scp.as_ref()?.scp;
        let icv_encryption = self.scp.as_ref()?.i & 0x10 != 0;
        let channel = self.channel.as_mut()?;
        let (cla, ins, p1, p2, data) = split(apdu);
        if data.len() < 8 {
            return None;
        }
        let (body, c_mac) = data.split_at(data.len() - 8);
        let lc = data.len() as u8;
        if scp == 2 {
            let encrypted = channel.authenticated && !body.is_empty();
            let plain = if encrypted {
                let decrypted = crypto::tdes_cbc_decrypt(&channel.enc, &[0; 8], body);
                crypto::unpad80(&decrypted)?.to_vec()
            } else {
                body.to_vec()
            };
            let header = [cla, ins, p1, p2, (plain.len() + 8) as u8];
            let icv: [u8; 8] = if channel.authenticated && icv_encryption {
                crypto::des_encrypt(&channel.mac, &channel.chain.clone().try_into().ok()?)
            } else {
                channel.chain.clone().try_into().ok()?
            };
            let expected = crypto::retail_mac(&channel.mac, &icv, &crypto::pad80(&[&header[..], &plain].concat(), 8));
            if !crypto::same(&expected, c_mac) {
                return None;
            }
            channel.chain = expected.to_vec();
            Some(plain)
        } else {
            if channel.authenticated {
                channel.counter += 1;
            }
            let header = [cla, ins, p1, p2, lc];
            let full = crypto::aes_cmac(&channel.mac, &[&channel.chain[..], &header, body].concat());
            if !crypto::same(&full[..8], c_mac) {
                return None;
            }
            channel.chain = full.to_vec();
            if channel.authenticated && !body.is_empty() {
                let icv = crypto::aes_encrypt(&channel.enc, &channel.counter.to_be_bytes());
                let decrypted = crypto::aes_cbc_decrypt(&channel.enc, &icv, body);
                Some(crypto::unpad80(&decrypted)?.to_vec())
            } else {
                Some(body.to_vec())
            }
        }
    }

    fn external_authenticate(&mut self, apdu: &[u8]) -> iso7816::Result<Response> {
        self.external_authentications += 1;
        let expected = self.channel.as_ref().map(|c| c.host_cryptogram.clone());
        let plain = self.unwrap(apdu);
        match (plain, expected) {
            (Some(plain), Some(expected)) if plain == expected => {
                self.channel.as_mut().expect("channel").authenticated = true;
                reply(&[], 0x9000)
            }
            _ => {
                self.failed_authentications += 1;
                self.channel = None;
                reply(&[], 0x6300)
            }
        }
    }

    /// Answers a command that arrived through an open channel.
    fn protected(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> iso7816::Result<Response> {
        match ins {
            0xca => {
                let tag = u16::from_be_bytes([p1, p2]);
                let (mut data, sw) = self.unlocked_data.get(&tag).cloned().unwrap_or((Vec::new(), 0x6a88));
                if tag == 0xff21 && sw == 0x9000 {
                    data = samples::card_resources_with(self.free_persistent);
                }
                reply(&data, sw)
            }
            0xf2 => self.get_status(p1, p2, data),
            0xe6 => self.install(p1, data),
            0xe8 => self.load(p1, p2, data),
            0xe4 => self.delete(p2, data),
            0xd8 => self.put_key(p1, p2, data),
            _ => reply(&[], 0x6d00),
        }
    }

    /// INSTALL [for load] and [for install and make selectable].
    fn install(&mut self, p1: u8, data: &[u8]) -> iso7816::Result<Response> {
        let mut fields = Vec::new();
        let mut rest = data;
        while let [length, tail @ ..] = rest {
            let length = usize::from(*length);
            if tail.len() < length {
                return reply(&[], 0x6a80);
            }
            fields.push(tail[..length].to_vec());
            rest = &tail[length..];
        }
        let exists = |aid: &[u8]| self.registry.iter().any(|e| e.aid == aid);
        match p1 {
            0x02 if fields.len() == 5 => {
                if exists(&fields[0]) {
                    return reply(&[], 0x6985);
                }
                self.loading = Some((fields[0].clone(), Vec::new()));
                reply(&[0x00], 0x9000)
            }
            0x0c if fields.len() == 6 => {
                if let Some(sw) = self.refuse_install {
                    return reply(&[], sw);
                }
                let (package, applet, instance) = (&fields[0], &fields[1], &fields[2]);
                let known = self.registry.iter().any(|e| e.scope == 0x20 && e.aid == *package && e.modules.contains(applet));
                if !known {
                    return reply(&[], 0x6a88);
                }
                if exists(instance) {
                    return reply(&[], 0x6985);
                }
                self.registry.push(FakeEntry::application(instance, package, fields[3][0]));
                self.free_persistent = self.free_persistent.saturating_sub(1_500);
                reply(&[0x00], 0x9000)
            }
            _ => reply(&[], 0x6a80),
        }
    }

    /// LOAD: collects the blocks, then makes the package of the load file.
    fn load(&mut self, p1: u8, p2: u8, data: &[u8]) -> iso7816::Result<Response> {
        let Some((_, received)) = self.loading.as_mut() else {
            return reply(&[], 0x6985);
        };
        if let Some((block, sw)) = self.refuse_load_block
            && block == p2
        {
            self.loading = None;
            return reply(&[], sw);
        }
        received.extend_from_slice(data);
        if p1 & 0x80 == 0 {
            return reply(&[], 0x9000);
        }
        let (package, received) = self.loading.take().expect("checked above");
        let Ok(Some(load_file)) = tlv::find(&received, 0xc4) else { return reply(&[], 0x6a80) };
        let (version, modules) = Self::package_contents(load_file);
        let size = u32::try_from(load_file.len()).unwrap_or(u32::MAX);
        if size > self.free_persistent {
            return reply(&[], 0x6a84);
        }
        self.free_persistent -= size;
        let modules: Vec<&[u8]> = modules.iter().map(Vec::as_slice).collect();
        self.registry.push(FakeEntry::load_file(&package, version, &modules));
        reply(&[0x00], 0x9000)
    }

    /// The version and applet classes of a load file, from its Header
    /// and Applet components.
    fn package_contents(load_file: &[u8]) -> ((u8, u8), Vec<Vec<u8>>) {
        let mut version = (0, 0);
        let mut modules = Vec::new();
        let mut rest = load_file;
        while let [tag, high, low, tail @ ..] = rest {
            let size = usize::from(u16::from_be_bytes([*high, *low])).min(tail.len());
            let info = &tail[..size];
            match tag {
                1 if info.len() > 9 => version = (info[8], info[7]),
                3 if !info.is_empty() => {
                    let mut at = 1;
                    for _ in 0..info[0] {
                        let Some(&length) = info.get(at) else { break };
                        let Some(aid) = info.get(at + 1..at + 1 + usize::from(length)) else { break };
                        modules.push(aid.to_vec());
                        at += 1 + usize::from(length) + 2;
                    }
                }
                _ => {}
            }
            rest = &tail[size..];
        }
        (version, modules)
    }

    /// PUT KEY of a whole key set: decrypts the keys with the channel's
    /// DEK, checks their check values, and replaces the set.
    fn put_key(&mut self, p1: u8, p2: u8, data: &[u8]) -> iso7816::Result<Response> {
        if let Some(sw) = self.refuse_put_key {
            return reply(&[], sw);
        }
        let (Some(channel), Some(scp)) = (self.channel.as_ref(), self.scp.as_ref()) else {
            return reply(&[], 0x6985);
        };
        if p2 != 0x81 || (p1 != 0 && p1 != scp.version) || (p1 == 0 && scp.version != 0xff) {
            return reply(&[], 0x6a80);
        }
        let Some((&version, mut rest)) = data.split_first() else { return reply(&[], 0x6a80) };
        let mut keys = Vec::new();
        let mut checks = vec![version];
        for _ in 0..3 {
            let key = match rest {
                [0x88, length, key_length, tail @ ..] if tail.len() + 1 >= usize::from(*length) && *length > 0 => {
                    let (encrypted, tail) = tail.split_at(usize::from(*length) - 1);
                    rest = tail;
                    let mut key = crypto::aes_cbc_decrypt(&channel.dek, &[0; 16], encrypted).to_vec();
                    key.truncate(usize::from(*key_length));
                    key
                }
                [0x80, length, tail @ ..] if tail.len() >= usize::from(*length) => {
                    let (encrypted, tail) = tail.split_at(usize::from(*length));
                    rest = tail;
                    crypto::tdes_ecb_decrypt(&channel.dek, encrypted).to_vec()
                }
                _ => return reply(&[], 0x6a80),
            };
            let expected = if scp.scp == 3 {
                crypto::aes_encrypt(&key, &[0x01; 16])[..3].to_vec()
            } else {
                crypto::tdes_ecb_encrypt(&key, &[0; 8])[..3].to_vec()
            };
            match rest {
                [3, a, b, c, tail @ ..] if [*a, *b, *c] == expected[..] => rest = tail,
                _ => return reply(&[], 0x6a80),
            }
            checks.extend_from_slice(&expected);
            keys.push(key);
        }
        let scp = self.scp.as_mut().expect("checked above");
        let [enc, mut mac, dek]: [Vec<u8>; 3] = keys.try_into().expect("three keys");
        if self.garble_put_key {
            mac[0] ^= 1;
        }
        (scp.enc, scp.mac, scp.dek, scp.version) = (enc, mac, dek, version);
        reply(&checks, 0x9000)
    }

    /// DELETE of an instance, or of a package with its instances when P2
    /// asks for related objects.
    fn delete(&mut self, p2: u8, data: &[u8]) -> iso7816::Result<Response> {
        let Ok(Some(aid)) = tlv::find(data, 0x4f).map(|aid| aid.map(<[u8]>::to_vec)) else {
            return reply(&[], 0x6a80);
        };
        let Some(entry) = self.registry.iter().find(|e| e.aid == aid && e.scope != 0x80) else {
            return reply(&[], 0x6a88);
        };
        let instances = self.registry.iter().any(|e| e.load_file.as_deref() == Some(&aid[..]));
        if entry.scope == 0x20 && instances && p2 & 0x80 == 0 {
            return reply(&[], 0x6985);
        }
        self.registry.retain(|e| e.aid != aid && (p2 & 0x80 == 0 || e.load_file.as_deref() != Some(&aid[..])));
        reply(&[0x00], 0x9000)
    }

    fn get_status(&mut self, p1: u8, p2: u8, data: &[u8]) -> iso7816::Result<Response> {
        if data != [0x4f, 0x00] {
            return reply(&[], 0x6a80);
        }
        let tagged = p2 & 0x02 != 0;
        if tagged && !self.tagged_status {
            return reply(&[], 0x6a86);
        }
        let scope = if p1 == 0x10 { 0x20 } else { p1 };
        let entries: Vec<&FakeEntry> = self.registry.iter().filter(|e| e.scope == scope).collect();
        if p2 & 0x01 == 0 {
            self.status_cursor = 0;
        }
        if entries.is_empty() {
            return reply(&[], 0x6a88);
        }
        let page: Vec<&FakeEntry> = entries.iter().skip(self.status_cursor).take(self.page_size).copied().collect();
        self.status_cursor += page.len();
        let more = self.status_cursor < entries.len();
        let mut out = Vec::new();
        for entry in page {
            if tagged {
                let mut fields = [tlv::encode(0x4f, &entry.aid), tlv::encode(0x9f70, &[entry.life_cycle])].concat();
                if scope != 0x20 {
                    fields.extend(tlv::encode(0xc5, &[entry.privileges, 0x00, 0x00]));
                }
                if let Some(load_file) = &entry.load_file {
                    fields.extend(tlv::encode(0xc4, load_file));
                }
                if let Some((major, minor)) = entry.version {
                    fields.extend(tlv::encode(0xce, &[major, minor]));
                }
                if p1 == 0x10 {
                    for module in &entry.modules {
                        fields.extend(tlv::encode(0x84, module));
                    }
                }
                out.extend(tlv::encode(0xe3, &fields));
            } else {
                out.push(entry.aid.len() as u8);
                out.extend_from_slice(&entry.aid);
                out.extend_from_slice(&[entry.life_cycle, entry.privileges]);
                if p1 == 0x10 {
                    out.push(entry.modules.len() as u8);
                    for module in &entry.modules {
                        out.push(module.len() as u8);
                        out.extend_from_slice(module);
                    }
                }
            }
        }
        reply(&out, if more { 0x6310 } else { 0x9000 })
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
        let (cla, ins, p1, p2, data) = split(apdu);
        let data = data.to_vec();
        match (cla, ins, p1) {
            (_, 0xa4, 0x04) => {
                // Selecting closes any secure channel.
                self.channel = None;
                if (data.is_empty() && self.default_selected) || data == self.isd_aid {
                    reply(&self.fci(), self.selected())
                } else {
                    reply(&[], 0x6a82)
                }
            }
            (0x80, 0x50, _) => self.initialize_update(p1, &data),
            (0x84, 0x82, _) => self.external_authenticate(apdu),
            (0x84, _, _) => {
                if !self.authenticated() {
                    return reply(&[], 0x6982);
                }
                match self.unwrap(apdu) {
                    Some(plain) => {
                        self.plain_commands.push([&[0x80, ins, p1, p2][..], &plain].concat());
                        self.protected(ins, p1, p2, &plain)
                    }
                    None => {
                        self.channel = None;
                        reply(&[], 0x6982)
                    }
                }
            }
            // A command in the clear ends an open channel.
            _ if self.authenticated() => {
                self.channel = None;
                reply(&[], 0x6982)
            }
            (_, 0xca, _) => {
                let (data, sw) = self.data.get(&u16::from_be_bytes([p1, p2])).cloned().unwrap_or((Vec::new(), 0x6a88));
                reply(&data, sw)
            }
            _ => reply(&[], 0x6d00),
        }
    }
}
