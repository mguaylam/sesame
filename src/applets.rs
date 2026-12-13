// SPDX-License-Identifier: GPL-3.0-or-later

//! What Sésame knows about applets and packages, in words for people.

use globalplatform::compat::{Finding, is_platform_package};
use globalplatform::registry::{Application, CardLifeCycle, LoadFile, Registry};
use globalplatform::{CapError, CapFile, Error, KeyError, Protocol, install};

use crate::{card_pins, catalogue};
use crate::i18n::gettext;

/// An applet Sésame recognizes by the AID of its instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    Fido,
    OpenPgp,
    Piv,
}

impl Known {
    /// Recognizes an instance by its AID: these are the AIDs of the
    /// standards, whoever wrote the applet.
    pub fn from_instance(aid: &[u8]) -> Option<Self> {
        if aid.starts_with(&[0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01]) {
            Some(Self::Fido)
        } else if aid.starts_with(&[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01]) {
            Some(Self::OpenPgp)
        } else if aid.starts_with(&[0xa0, 0x00, 0x00, 0x03, 0x08]) {
            Some(Self::Piv)
        } else {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Fido => "FIDO2",
            Self::OpenPgp => "OpenPGP",
            Self::Piv => "PIV",
        }
    }

    pub fn purpose(self) -> String {
        match self {
            Self::Fido => gettext("Passkeys"),
            Self::OpenPgp => gettext("Signing, encryption and SSH"),
            Self::Piv => gettext("Smart card sign-in and certificates"),
        }
    }
}

/// The applets to show, without security domains.
pub fn applets(registry: &Registry) -> Vec<&Application> {
    registry.applications.iter().filter(|a| !a.privileges.security_domain()).collect()
}

/// The packages that are neither the platform's nor behind an applet.
pub fn other_packages(registry: &Registry) -> Vec<&LoadFile> {
    registry
        .load_files
        .iter()
        .filter(|f| !is_platform_package(&f.aid))
        .filter(|f| !registry.applications.iter().any(|a| a.load_file.as_ref() == Some(&f.aid)))
        .collect()
}

/// The platform's packages.
pub fn platform_packages(registry: &Registry) -> Vec<&LoadFile> {
    registry.load_files.iter().filter(|f| is_platform_package(&f.aid)).collect()
}

/// The estimated size of an applet, from its package.
pub fn applet_size(application: &Application) -> Option<u32> {
    application.load_file.as_deref().and_then(catalogue::installed_size)
}

/// The Java Card version of `javacard.framework` versions that are known
/// for certain.
pub fn java_card_of_framework(version: (u8, u8)) -> Option<&'static str> {
    match version {
        (1, 3) => Some("2.2.2"),
        (1, 4) => Some("3.0.1"),
        (1, 5) => Some("3.0.4"),
        (1, 6) => Some("3.0.5"),
        (1, 8) => Some("3.1"),
        _ => None,
    }
}

/// The AID of `javacard.framework`.
pub const FRAMEWORK: [u8; 7] = [0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01];

/// The Java Card version, from the version of `javacard.framework` in the
/// registry.
pub fn java_card(registry: &Registry) -> Option<String> {
    let (major, minor) = registry.package_version(&FRAMEWORK)?;
    Some(match java_card_of_framework((major, minor)) {
        Some(version) => version.to_owned(),
        None => gettext("API {major}.{minor}").replace("{major}", &major.to_string()).replace("{minor}", &minor.to_string()),
    })
}

/// The name of a package of the Java Card or GlobalPlatform API, or its
/// AID in hexadecimal.
pub fn package_name(aid: &[u8]) -> String {
    let name = match aid {
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x00, 0x01] => "java.lang",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x00, 0x02] => "java.io",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x00, 0x03] => "java.rmi",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01] => "javacard.framework",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01, 0x01] => "javacard.framework.service",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x02] => "javacard.security",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x01] => "javacardx.crypto",
        [0xa0, 0x00, 0x00, 0x00, 0x62, 0x02, 0x09] => "javacardx.apdu",
        [0xa0, 0x00, 0x00, 0x01, 0x51, 0x00] => "org.globalplatform",
        _ => return hex(aid),
    };
    name.to_owned()
}

/// A version as "1.5".
fn version((major, minor): (u8, u8)) -> String {
    format!("{major}.{minor}")
}

/// A check of an applet file against the card: a title and a sentence.
pub fn finding_text(finding: &Finding) -> (String, String) {
    let needed_text = |template: String, needed: (u8, u8), present: Option<(u8, u8)>| {
        let text = template.replace("{needed}", &version(needed));
        match present {
            Some(present) => text.replace("{present}", &version(present)),
            None => text,
        }
    };
    match finding {
        Finding::ImportMet { needed, present } | Finding::ImportTooOld { needed, present } => (
            package_name(&needed.aid),
            needed_text(gettext("Version {needed} needed, {present} on the card"), needed.version, Some(*present)),
        ),
        Finding::ImportNotListed { needed } => (
            package_name(&needed.aid),
            needed_text(gettext("Version {needed} needed, not listed by the card"), needed.version, None),
        ),
        Finding::ImportMissing { needed } => (
            package_name(&needed.aid),
            needed_text(gettext("Version {needed} needed, not on the card"), needed.version, None),
        ),
        Finding::AlreadyLoaded { present } => (
            gettext("Already Installed"),
            match present {
                Some(present) => gettext("Version {} is on the card").replace("{}", &version(*present)),
                None => gettext("This package is already on the card"),
            },
        ),
        Finding::Space { needed, free } => (
            gettext("Space"),
            gettext("≈ {needed} needed, {free} free")
                .replace("{needed}", &kilobytes(*needed))
                .replace("{free}", &kilobytes(*free)),
        ),
        Finding::SpaceAtLeast { needed, free } => (
            gettext("Space"),
            gettext("At least {needed} needed, {free} free: the size once installed is not known")
                .replace("{needed}", &kilobytes(*needed))
                .replace("{free}", &kilobytes(*free)),
        ),
        Finding::SpaceNotReported => (gettext("Space"), gettext("The card does not say how much is free")),
        Finding::CardState(state) => {
            (gettext("Card State"), life_cycle(*state).unwrap_or_else(|| format!("{state:?}")))
        }
    }
}

/// How a build differs from its siblings, for instance “RSA keys up to
/// 4096 bits, with secure messaging”.
pub fn variant_text(variant: &catalogue::Variant) -> String {
    if variant.secure_messaging {
        gettext("RSA keys up to {} bits, with secure messaging")
    } else {
        gettext("RSA keys up to {} bits, without secure messaging")
    }
    .replace("{}", &variant.rsa_bits.to_string())
}

/// What a build takes once installed: the measured size, or at least its
/// load file when it was not measured.
pub fn installed_size_text(entry: &catalogue::Entry, cap: &CapFile) -> String {
    match entry.installed_size {
        Some(size) => format!("≈ {}", kilobytes(size)),
        None => gettext("At least {}, not measured").replace("{}", &kilobytes(cap.load_file().len() as u32)),
    }
}

/// What a removal deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalKind {
    /// An applet Sésame knows.
    Applet(Known),
    /// An applet it does not know.
    Unknown,
    /// A package without an applet.
    Package,
}

/// What a removal erases, in one or two sentences.
///
/// `reinstallable` says whether Sésame can put back what is removed, from
/// the file of a recognized build; when it cannot, the text says so.
pub fn removal_consequence(kind: RemovalKind, reinstallable: bool) -> String {
    let erased = match kind {
        RemovalKind::Applet(Known::Fido) => gettext(
            "This erases every passkey on the card, for good. Sites that use them will no longer accept this card: \
             add another way to sign in to them first.",
        ),
        RemovalKind::Applet(Known::OpenPgp) => gettext(
            "This erases its signing, encryption and SSH keys, for good. Keys made on the card have no other copy: \
             what they encrypted can no longer be decrypted.",
        ),
        RemovalKind::Applet(Known::Piv) => gettext("This erases its certificates and keys, for good."),
        RemovalKind::Unknown => gettext("This erases everything this applet holds, for good."),
        RemovalKind::Package => gettext("This removes the package and frees its memory."),
    };
    if reinstallable {
        erased
    } else {
        format!(
            "{erased} {}",
            gettext("Sésame cannot put it back, even from a file: it may be gone from this card for good.")
        )
    }
}

/// What the user must tick before a removal that erases passkeys, or that
/// Sésame cannot undo.
pub fn removal_acknowledgement(kind: RemovalKind, reinstallable: bool) -> Option<String> {
    match kind {
        RemovalKind::Applet(Known::Fido) => Some(gettext("I understand that every passkey on this card will be erased")),
        _ if !reinstallable => Some(gettext("I understand that Sésame cannot put it back")),
        _ => None,
    }
}

/// Why an installation failed, and what was left on the card.
pub fn install_failure_message(failure: &install::Failure) -> String {
    let reason = match &failure.error {
        Error::StatusWord(0x6a84) => gettext("The card does not have enough memory."),
        Error::StatusWord(0x6985) => gettext("The card refused: this package or applet may already be on it."),
        Error::StatusWord(0x6a80) => gettext("The card refused the applet's data."),
        other => error_message(other),
    };
    let left = match &failure.cleanup {
        install::Cleanup::NotNeeded => gettext("Nothing was left on the card."),
        install::Cleanup::Done => gettext("Sésame removed what it had loaded."),
        install::Cleanup::Failed(_) => {
            gettext("Sésame could not remove what it had loaded: the package may still be on the card.")
        }
    };
    format!("{reason} {left}")
}

/// Why a file could not be read as an applet.
pub fn cap_error_message(error: &CapError) -> String {
    match error {
        CapError::TooLarge => gettext("This file is too large to be a Java Card applet."),
        CapError::Zip(_) | CapError::NoPackage => gettext("This file is not a Java Card applet (.cap)."),
        CapError::SeveralPackages | CapError::UnsupportedFormat(..) => {
            gettext("This applet file uses a format Sésame does not read.")
        }
        CapError::MissingComponent(_) | CapError::Malformed(_) => gettext("This applet file is damaged."),
    }
}

/// An AID in hexadecimal.
pub fn hex(aid: &[u8]) -> String {
    aid.iter().map(|b| format!("{b:02X}")).collect()
}

/// A size in kilobytes with one decimal, as "59.7 kB".
pub fn kilobytes(bytes: u32) -> String {
    let tenths = (u64::from(bytes) + 50) / 100;
    gettext("{whole}.{tenth} kB")
        .replace("{whole}", &(tenths / 10).to_string())
        .replace("{tenth}", &(tenths % 10).to_string())
}

/// The protocol and algorithm of a key set, as "SCP03, AES".
pub fn protocol(protocol: Protocol) -> String {
    match protocol {
        Protocol::Scp02 { .. } => gettext("SCP02, triple DES"),
        Protocol::Scp03 { .. } => gettext("SCP03, AES"),
    }
}

/// The card's life cycle, when it is worth mentioning.
pub fn life_cycle(state: CardLifeCycle) -> Option<String> {
    match state {
        CardLifeCycle::Secured => None,
        CardLifeCycle::OpReady => Some(gettext("Fresh from the factory (OP_READY)")),
        CardLifeCycle::Initialized => Some(gettext("Initialized")),
        CardLifeCycle::Locked => Some(gettext("Locked")),
        CardLifeCycle::Terminated => Some(gettext("Terminated")),
        CardLifeCycle::Other(code) => Some(format!("{code:02X}")),
    }
}

/// Why keys typed in the dialog were refused before anything was sent.
pub fn key_message(error: KeyError) -> String {
    match error {
        KeyError::Empty => gettext("Fill in the three keys."),
        KeyError::NotHex => gettext("Keys are written with the digits 0 to 9 and the letters A to F."),
        KeyError::WrongLength => gettext("Each key has 32, 48 or 64 characters."),
        KeyError::DifferentLengths => gettext("The three keys have the same length."),
    }
}

/// What went wrong with the security domain, in words for people.
pub fn error_message(error: &Error) -> String {
    match error {
        Error::CardCryptogram => {
            gettext("These keys do not match this card. Sésame stopped before presenting them to the card.")
        }
        Error::KeysRefused => gettext(
            "The card refused these keys. This counted as a failed attempt: after a few, the card may refuse \
             all administration for good.",
        ),
        Error::EncryptionKeyRefused => gettext(
            "The card took the MAC key but could not read what was encrypted with the ENC key. Check the ENC key.",
        ),
        Error::AuthenticationBlocked => gettext("The card no longer accepts admin keys."),
        Error::KeyVersionNotFound => gettext("The card has no keys with this version."),
        Error::KeyLength { expected } => {
            gettext("This card's keys have {} characters.").replace("{}", &(expected * 2).to_string())
        }
        Error::UnsupportedProtocol(_) => gettext("This card uses a secure channel that Sésame does not support yet."),
        Error::NoSecurityDomain => gettext("This card has no GlobalPlatform security domain."),
        Error::Card(error) => card_pins::error_message(error),
        other => gettext("The card could not complete the request ({}).").replace("{}", &other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_kilobytes_to_a_tenth() {
        assert_eq!(kilobytes(59_680), "59.7 kB");
        assert_eq!(kilobytes(1_321), "1.3 kB");
        assert_eq!(kilobytes(40), "0.0 kB");
        assert_eq!(kilobytes(123_772), "123.8 kB");
    }

    #[test]
    fn recognizes_instances_by_their_standard_aids() {
        assert_eq!(Known::from_instance(&[0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01]), Some(Known::Fido));
        assert_eq!(Known::from_instance(&[0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04]), Some(Known::OpenPgp));
        assert_eq!(Known::from_instance(&[0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10]), Some(Known::Piv));
        assert_eq!(Known::from_instance(&[0xa0, 0x00, 0x00, 0x01, 0x51]), None);
    }
}
