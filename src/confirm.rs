// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes to a card that the user approved, and other requests that
//! cannot be taken back.
//!
//! The worker only accepts writes wrapped in [`Confirmed`], and only
//! [`ask`] can wrap one, after the user picked the affirmative answer of a
//! confirmation dialog. Cancelling drops the write, and with it any PIN it
//! carries.

use std::cell::RefCell;

use adw::prelude::*;
use ctap2::{CredentialId, Pin};
use globalplatform::CapFile;
use iso7816::Secret;

use crate::card_pins::CardPinKind;
use crate::catalogue::Entry;
use crate::device::DeviceId;
use crate::i18n::gettext;

/// A write the user approved. It cannot be built outside this module.
pub struct Confirmed<W>(W);

impl<W> Confirmed<W> {
    pub fn get(&self) -> &W {
        &self.0
    }

    pub fn into_inner(self) -> W {
        self.0
    }
}

/// Setting the first PIN (`current` is `None`) or changing it.
pub struct PinChange {
    pub device_id: DeviceId,
    pub current: Option<Pin>,
    pub new: Pin,
}

/// Deleting one passkey.
pub struct Deletion {
    pub device_id: DeviceId,
    pub credential: CredentialId,
}

/// Changing or unblocking a PIN of the OpenPGP or PIV application.
pub struct CardPinWrite {
    pub device_id: DeviceId,
    pub kind: CardPinKind,
    /// The current PIN, the admin PIN or the PUK, depending on `kind`.
    pub authority: Secret,
    pub new: Secret,
}

/// Making the FIDO2 applet ask for the PIN every time, or not.
pub struct AlwaysUvChange {
    pub device_id: DeviceId,
    pub on: bool,
}

/// Making the OpenPGP application ask for the user PIN before each
/// signature, or only once.
pub struct SignaturePinChange {
    pub device_id: DeviceId,
    pub each_signature: bool,
}

/// Trying the publicly known factory keys of GlobalPlatform on a card.
/// It writes nothing, but a wrong attempt counts against the card's
/// limit, so it needs the user's approval like a write.
pub struct TestKeyTrial {
    pub device_id: DeviceId,
}

/// Installing an applet: loading its package and creating its instance.
pub struct AppletInstall {
    pub device_id: DeviceId,
    pub entry: &'static Entry,
    pub cap: CapFile,
    /// The AID of the new instance.
    pub instance: Vec<u8>,
}

/// The question a confirmation dialog asks.
pub struct Question {
    pub heading: String,
    pub body: String,
    /// The label of the affirmative button, with a mnemonic.
    pub action: String,
    /// Whether the write destroys something.
    pub destructive: bool,
}

/// Asks `question` and calls `on_confirm` with the confirmed write only if
/// the user picked the affirmative answer. Enter and Escape both cancel.
pub fn ask<W: 'static>(
    parent: &impl IsA<gtk::Widget>,
    question: Question,
    write: W,
    on_confirm: impl FnOnce(Confirmed<W>) + 'static,
) {
    let dialog = adw::AlertDialog::builder()
        .heading(&question.heading)
        .body(&question.body)
        .build();
    dialog.add_responses(&[("cancel", &gettext("_Cancel")), ("confirm", &question.action)]);
    dialog.set_response_appearance(
        "confirm",
        if question.destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested },
    );
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");

    let pending = RefCell::new(Some((write, on_confirm)));
    dialog.connect_response(None, move |_, response| {
        if let Some((write, on_confirm)) = pending.take()
            && response == "confirm"
        {
            on_confirm(Confirmed(write));
        }
    });
    dialog.present(Some(parent));
}
