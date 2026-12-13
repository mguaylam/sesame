// SPDX-License-Identifier: GPL-3.0-or-later

//! The applets Sésame installs: builds it recognizes by the SHA-256 of
//! their load file (see [`globalplatform::cap`]). A CAP file that is not
//! listed here is refused, so that Sésame can always say what an applet
//! does and what removing it erases.

use globalplatform::CapFile;

use crate::applets::Known;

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
}

/// The known builds.
pub const ENTRIES: [Entry; 2] = [
    Entry {
        name: "FIDO2Applet",
        known: Known::Fido,
        load_hash: "c9444eababd4533a80929d924d4ff7777fd6d0b8ec287026e6ee1569893f53c5",
        package: &[0xa0, 0x00, 0x00, 0x06, 0x47],
        installed_size: 39_200,
    },
    Entry {
        name: "SmartPGP",
        known: Known::OpenPgp,
        load_hash: "7e42dbbd690d36026b76af871db8010f061d35c78dd79c2794aabf6e97027fdd",
        package: &[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01],
        installed_size: 24_900,
    },
];

/// The entry for a CAP file, if Sésame knows this build.
pub fn find(cap: &CapFile) -> Option<&'static Entry> {
    let hash: String = cap.load_hash().iter().map(|b| format!("{b:02x}")).collect();
    ENTRIES.iter().find(|entry| entry.load_hash == hash && entry.package == cap.package.aid)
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
