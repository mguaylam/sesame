// SPDX-License-Identifier: GPL-3.0-or-later

//! The applets Sésame installs: builds it recognizes by the SHA-256 of
//! their load file (see [`globalplatform::cap`]). A CAP file that is not
//! listed here is refused, so that Sésame can always say what an applet
//! does and what removing it erases.
//!
//! The builds are the CAP files their projects publish. Their load files
//! were also built again from the tagged sources, with the same hashes.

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

/// How a build differs from the other builds of the same release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Variant {
    /// The largest RSA key it handles, in bits.
    pub rsa_bits: u16,
    /// Whether it offers secure messaging.
    pub secure_messaging: bool,
}

/// A build of an applet that Sésame knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The project's name.
    pub name: &'static str,
    /// The release the build comes from.
    pub version: &'static str,
    /// The page of that release, where its files are published.
    pub release_page: &'static str,
    /// The names of the files of that release that Sésame recognizes.
    pub files: &'static str,
    /// How this build differs from the others of the release, if it has
    /// siblings.
    pub variant: Option<Variant>,
    /// What the applet is for.
    pub known: Known,
    /// The SHA-256 of the load file, in lowercase hexadecimal.
    pub load_hash: &'static str,
    /// The package AID.
    pub package: &'static [u8],
    /// What the package takes once installed with its applet, measured on
    /// a JCOP 4 card as the drop in free memory; `None` when not measured.
    pub installed_size: Option<u32>,
    /// How its instance AID is made.
    pub instance: Instance,
    /// What to change right after installing it.
    pub factory: Factory,
}

/// Whether Sésame can install the package `aid` again, from the file of
/// one of its recognized builds.
pub fn installs_package(aid: &[u8]) -> bool {
    ENTRIES.iter().any(|entry| entry.package == aid)
}

const SMART_PGP: Entry = Entry {
    name: "SmartPGP",
    version: "1.23.2.0",
    release_page: "https://github.com/github-af/SmartPGP/releases/tag/v1.23.2.0-javacard-3.1",
    files: "SmartPGPApplet-v1.23.2.0-javacard-3.0.4-*.cap",
    variant: None,
    known: Known::OpenPgp,
    load_hash: "",
    package: &[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01],
    installed_size: None,
    // D2 76 00 01 24 01, version 03 04, manufacturer, serial, 00 00
    // (OpenPGP card specification 3.4, 4.2.1).
    instance: Instance::RandomSerial { from: 10, to: 14 },
    factory: Factory::Pins { user: "123456", admin: "12345678" },
};

/// The known builds, the first of each project first.
pub const ENTRIES: [Entry; 7] = [
    Entry {
        name: "FIDO2Applet",
        version: "2.5.0",
        release_page: "https://github.com/BryanJacobs/FIDO2Applet/releases/tag/v2.5.0",
        files: "FIDO2.cap",
        variant: None,
        known: Known::Fido,
        load_hash: "c9444eababd4533a80929d924d4ff7777fd6d0b8ec287026e6ee1569893f53c5",
        package: &[0xa0, 0x00, 0x00, 0x06, 0x47],
        installed_size: Some(39_200),
        instance: Instance::SameAsApplet,
        factory: Factory::NoPin,
    },
    // The six builds for Java Card 3.0.4; only the first was measured.
    Entry {
        variant: Some(Variant { rsa_bits: 2048, secure_messaging: false }),
        load_hash: "7e42dbbd690d36026b76af871db8010f061d35c78dd79c2794aabf6e97027fdd",
        installed_size: Some(24_900),
        ..SMART_PGP
    },
    Entry {
        variant: Some(Variant { rsa_bits: 3072, secure_messaging: false }),
        load_hash: "bd8643d2286442d426cfd308f2f5144fca3498c4a09d24147ba8c2634f0efa93",
        installed_size: None,
        ..SMART_PGP
    },
    Entry {
        variant: Some(Variant { rsa_bits: 4096, secure_messaging: false }),
        load_hash: "dc5f45cb21043eccb9f303260fcce41426eee159752f2f5999d16e99792ad549",
        installed_size: None,
        ..SMART_PGP
    },
    Entry {
        variant: Some(Variant { rsa_bits: 2048, secure_messaging: true }),
        load_hash: "ad86fe45ea4c997bb2bae12dc245dbb7be794dbbdbbb33fad2f95e107ee754b6",
        installed_size: None,
        ..SMART_PGP
    },
    Entry {
        variant: Some(Variant { rsa_bits: 3072, secure_messaging: true }),
        load_hash: "b37568c0d0f3ac09784ace39ce88ed5c3f63e8f90594cf44ba37017ad93bcf66",
        installed_size: None,
        ..SMART_PGP
    },
    Entry {
        variant: Some(Variant { rsa_bits: 4096, secure_messaging: true }),
        load_hash: "b5fc5ebca417e154c3e0c87a63816499dc9b0aa8cad2ced77a1481ac1f84c506",
        installed_size: None,
        ..SMART_PGP
    },
];

/// One entry for each project, in catalogue order.
pub fn projects() -> impl Iterator<Item = &'static Entry> {
    ENTRIES.iter().enumerate().filter(|(index, entry)| ENTRIES[..*index].iter().all(|e| e.name != entry.name)).map(|(_, e)| e)
}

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

/// The size a package takes once installed, if Sésame knows it: only when
/// every build of that package was measured, with the same result, since
/// the card does not say which build it holds.
pub fn installed_size(package: &[u8]) -> Option<u32> {
    let mut sizes = ENTRIES.iter().filter(|entry| entry.package == package).map(|entry| entry.installed_size);
    let first = sizes.next()??;
    sizes.all(|size| size == Some(first)).then_some(first)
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
        // SmartPGP has builds that were not measured.
        assert_eq!(installed_size(&[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01]), None);
    }

    #[test]
    fn lists_each_project_once() {
        let names: Vec<&str> = projects().map(|entry| entry.name).collect();
        assert_eq!(names, ["FIDO2Applet", "SmartPGP"]);
        for entry in &ENTRIES {
            assert!(entry.release_page.starts_with("https://github.com/"));
            // Builds of one project differ by their variant.
            assert!(ENTRIES.iter().filter(|e| e.name == entry.name && e.variant == entry.variant).count() == 1);
        }
    }
}
