// SPDX-License-Identifier: GPL-3.0-or-later

//! Turns what a card reports into text for people.

use std::ffi::CStr;

use ctap2::{AuthenticatorInfo, Error, PinRetries, Status, TransportError};

use crate::device::DeviceId;
use crate::i18n::{gettext, ngettext};

/// Fills `{}` in a plural message with `n`.
pub fn plural(singular: &str, plural: &str, n: u64) -> String {
    let count = u32::try_from(n).unwrap_or(u32::MAX);
    ngettext(singular, plural, count).replace("{}", &n.to_string())
}

/// The name shown for a card, from the kind of reader it is in.
pub fn device_title(contactless: bool) -> String {
    if contactless { gettext("Contactless Card") } else { gettext("Smart Card") }
}

/// How a device is connected: the reader of a card, or the USB node of a
/// key.
pub fn connection(device: &DeviceId) -> String {
    match device {
        DeviceId::Pcsc(reader) => reader_name(reader),
        DeviceId::Hid(path) => gettext("USB ({})").replace("{}", &path.display().to_string()),
    }
}

/// A reader name without the slot numbers PC/SC appends to it.
fn reader_name(reader: &CStr) -> String {
    let name = reader.to_string_lossy();
    // "Vendor Model [Interface] (serial) 00 00" → "Vendor Model [Interface]"
    match name.find(" (") {
        Some(end) => name[..end].to_owned(),
        None => name.trim_end_matches(|c: char| c.is_ascii_digit() || c == ' ').to_owned(),
    }
}

/// The protocol versions, newest first and without pre-releases.
pub fn versions(info: &AuthenticatorInfo) -> String {
    let mut names: Vec<&str> = info
        .versions
        .iter()
        .filter_map(|version| match version.as_str() {
            "FIDO_2_1" => Some("FIDO 2.1"),
            "FIDO_2_0" => Some("FIDO 2.0"),
            "U2F_V2" => Some("U2F"),
            "FIDO_2_1_PRE" => None,
            other => Some(other),
        })
        .collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    names.join(", ")
}

/// COSE algorithm identifiers by their usual names.
pub fn algorithms(info: &AuthenticatorInfo) -> String {
    info.algorithms
        .iter()
        .map(|alg| match alg {
            -7 => "ES256".to_owned(),
            -8 => "EdDSA".to_owned(),
            -35 => "ES384".to_owned(),
            -36 => "ES512".to_owned(),
            -47 => "ES256K".to_owned(),
            -257 => "RS256".to_owned(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The AAGUID, or a note that the key does not give one.
pub fn aaguid(info: &AuthenticatorInfo) -> String {
    if info.aaguid.0 == [0; 16] { gettext("Not provided") } else { info.aaguid.to_string() }
}

/// Room left for passkeys. Authenticators estimate it, and some cap the
/// number they report, so it is a lower bound.
pub fn room(remaining: u64) -> String {
    plural("At least {} more", "At least {} more", remaining)
}

/// A one-line summary of the PIN state.
pub fn pin_state(info: &AuthenticatorInfo, retries: Option<PinRetries>) -> String {
    if !info.pin_is_set() {
        return gettext("Not set");
    }
    match retries {
        Some(r) if r.retries == 0 => gettext("Blocked"),
        Some(r) if r.power_cycle_required => gettext("Suspended: remove and insert the card again"),
        Some(r) => plural("Set, {} attempt left", "Set, {} attempts left", r.retries),
        None => gettext("Set"),
    }
}

/// Whether a PIN attempt is possible right now.
pub fn pin_usable(info: &AuthenticatorInfo, retries: Option<PinRetries>) -> bool {
    info.pin_is_set() && retries.is_none_or(|r| r.retries > 0 && !r.power_cycle_required)
}

/// What went wrong, in words for people.
pub fn error(error: &Error) -> String {
    match error {
        Error::Status(Status::PinInvalid) => gettext("Wrong PIN."),
        Error::Status(Status::PinBlocked) => gettext("The PIN is blocked."),
        Error::Status(Status::PinAuthBlocked) => {
            gettext("Too many wrong PINs in a row. Remove the card and insert it again to continue.")
        }
        Error::Status(Status::PinNotSet) => gettext("No PIN is set on this key."),
        Error::Status(Status::PinAuthInvalid) => gettext("The key ended the session. Enter the PIN again."),
        Error::Transport(TransportError::Removed) => gettext("The security key was removed."),
        Error::Transport(TransportError::Busy) => {
            gettext("Another application is using the security key. Try again in a moment.")
        }
        Error::Transport(TransportError::ServiceUnavailable) => {
            gettext("The smart card service is not available.")
        }
        Error::Transport(TransportError::NotFido) => gettext("This card is not a FIDO security key."),
        other => {
            let detail = other.to_string();
            gettext("The security key could not complete the request ({}).").replace("{}", &detail)
        }
    }
}
