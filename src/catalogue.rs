// SPDX-License-Identifier: GPL-3.0-or-later

//! The applets Sésame installs: builds it recognizes by the SHA-256 of
//! their load file (see [`globalplatform::cap`]). A CAP file that is not
//! listed here is refused, so that Sésame can always say what an applet
//! does and what removing it erases.

use globalplatform::{CapFile, install};

use crate::applets::Known;

/// How the AID of a new instance is made from the applet class AID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instance {
    /// The same AID.
    SameAsApplet,
    /// The same AID with random bytes `from..to`: the serial number of an
    /// OpenPGP card, which must differ from card to card.
    RandomSerial { from: usize, to: usize },
}

/// The state an applet starts in, which the user should change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factory {
    /// No PIN: anyone holding the card can use it until one is set.
    NoPin,
    /// Public factory PINs.
    Pins { user: &'static str, admin: &'static str },
}

/// A build of an applet that Sésame knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The project's name.
    pub name: &'static str,
    /// What the applet is for.
    pub known: Known,
    /// The SHA-256 of the load file, in lowercase hexadecimal.
    pub load_hash: &'static str,
    /// The package AID.
    pub package: &'static [u8],
    /// What the package takes once installed with its applet, measured on
    /// a JCOP 4 card as the drop in free memory.
    pub installed_size: u32,
    /// How its instance AID is made.
    pub instance: Instance,
    /// What to change right after installing it.
    pub factory: Factory,
}

/// The known builds.
/// Whether Sésame can install the package `aid` again, from the file of
/// one of its recognized builds.
pub fn installs_package(aid: &[u8]) -> bool {
    ENTRIES.iter().any(|entry| entry.package == aid)
}

pub const ENTRIES: [Entry; 2] = [
    Entry {
        name: "FIDO2Applet",
        known: Known::Fido,
        load_hash: "c9444eababd4533a80929d924d4ff7777fd6d0b8ec287026e6ee1569893f53c5",
        package: &[0xa0, 0x00, 0x00, 0x06, 0x47],
        installed_size: 39_200,
        instance: Instance::SameAsApplet,
        factory: Factory::NoPin,
    },
    Entry {
        name: "SmartPGP",
        known: Known::OpenPgp,
        load_hash: "7e42dbbd690d36026b76af871db8010f061d35c78dd79c2794aabf6e97027fdd",
        package: &[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01],
        installed_size: 24_900,
        // D2 76 00 01 24 01, version 03 04, manufacturer, serial, 00 00
        // (OpenPGP card specification 3.4, 4.2.1).
        instance: Instance::RandomSerial { from: 10, to: 14 },
        factory: Factory::Pins { user: "123456", admin: "12345678" },
    },
];

/// The entry for a CAP file, if Sésame knows this build.
pub fn find(cap: &CapFile) -> Option<&'static Entry> {
    let hash: String = cap.load_hash().iter().map(|b| format!("{b:02x}")).collect();
    ENTRIES.iter().find(|entry| entry.load_hash == hash && entry.package == cap.package.aid)
}

/// The AID for a new instance of the first applet of `cap`.
pub fn instance_aid(entry: &Entry, cap: &CapFile) -> Result<Vec<u8>, globalplatform::Error> {
    let applet = cap.applets.first().ok_or(globalplatform::Error::Malformed("no applet in the package"))?;
    match entry.instance {
        Instance::SameAsApplet => Ok(applet.clone()),
        Instance::RandomSerial { from, to } => install::with_random_bytes(applet, from..to),
    }
}

/// The size a package takes once installed, if Sésame knows it.
pub fn installed_size(package: &[u8]) -> Option<u32> {
    ENTRIES.iter().find(|entry| entry.package == package).map(|entry| entry.installed_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_build_it_does_not_know() {
        let cap = CapFile::parse(&globalplatform::cap::samples::hello()).unwrap();
        assert_eq!(find(&cap), None);
    }

    #[test]
    fn lists_each_build_once() {
        for (index, entry) in ENTRIES.iter().enumerate() {
            assert_eq!(entry.load_hash.len(), 64);
            assert!(entry.load_hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            assert!(ENTRIES[index + 1..].iter().all(|other| other.load_hash != entry.load_hash));
        }
        assert_eq!(installed_size(&[0xa0, 0x00, 0x00, 0x06, 0x47]), Some(39_200));
    }
}
