// SPDX-License-Identifier: GPL-3.0-or-later

//! What Sésame knows about applets and packages, in words for people.

use globalplatform::registry::{Application, CardLifeCycle, LoadFile, Registry};
use globalplatform::{Error, KeyError, Protocol};

use crate::card_pins;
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

/// The room a package takes once installed with its applet, measured on
/// a JCOP 4 card as the drop in free memory. Cards differ, so these are
/// shown as estimates.
fn estimated_size(package: &[u8]) -> Option<u32> {
    match package {
        // FIDO2Applet
        [0xa0, 0x00, 0x00, 0x06, 0x47] => Some(39_200),
        // SmartPGP
        [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01] => Some(24_900),
        _ => None,
    }
}

/// Whether a package belongs to the platform: the Java Card API or the
/// GlobalPlatform API, which come with the card.
pub fn is_platform_package(aid: &[u8]) -> bool {
    aid.starts_with(&[0xa0, 0x00, 0x00, 0x00, 0x62]) || aid.starts_with(&[0xa0, 0x00, 0x00, 0x01, 0x51])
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
    application.load_file.as_deref().and_then(estimated_size)
}

/// The Java Card version of `javacard.framework` versions that are known
/// for certain.
fn java_card_of_framework(version: (u8, u8)) -> Option<&'static str> {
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
