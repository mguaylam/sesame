// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for a PIN, always showing the attempts left before an entry.

use std::rc::Rc;

use adw::prelude::*;
use ctap2::{Pin, PinError};
use gtk::glib;
use zeroize::Zeroizing;

use crate::change_pin_dialog::{Attempts, Typed};
use crate::format;
use crate::i18n::gettext;

/// What the dialog is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Show the passkeys.
    Unlock,
    /// Delete a passkey the user already approved deleting.
    Delete,
    /// Change a FIDO2 setting the user already approved changing.
    FidoSetting,
    /// Change an OpenPGP setting the user already approved changing.
    OpenPgpSetting,
}

/// The dialog that asks for the PIN of a card.
///
/// It sends nothing by itself: it hands what was typed to `on_submit`, once
/// per click, which checks it and sends it, or returns the message to
/// show. Then it waits for [`PinDialog::fail`] or [`PinDialog::close`].
pub struct PinDialog {
    dialog: adw::Dialog,
    entry: adw::PasswordEntryRow,
    unlock: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
    attempts: gtk::Label,
}

impl PinDialog {
    pub fn new(purpose: Purpose, on_submit: impl Fn(Typed) -> Result<(), String> + 'static) -> Rc<Self> {
        let (title, description, action) = match purpose {
            Purpose::Unlock => (
                gettext("Unlock Passkeys"),
                gettext("Enter the PIN of this security key to show its passkeys."),
                gettext("_Unlock"),
            ),
            Purpose::Delete => (
                gettext("PIN Required"),
                gettext("The security key asks for its PIN again before it deletes this passkey."),
                gettext("_Delete"),
            ),
            Purpose::FidoSetting => (
                gettext("PIN Required"),
                gettext("The security key asks for its PIN before it changes this setting."),
                gettext("_Change"),
            ),
            Purpose::OpenPgpSetting => (
                gettext("Admin PIN Required"),
                gettext("The OpenPGP application asks for its admin PIN before it changes this setting."),
                gettext("_Change"),
            ),
        };
        let label = match purpose {
            Purpose::OpenPgpSetting => gettext("Admin PIN"),
            _ => gettext("PIN"),
        };
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let unlock = gtk::Button::builder()
            .label(action)
            .use_underline(true)
            .sensitive(false)
            .css_classes([match purpose {
                Purpose::Delete => "destructive-action",
                _ => "suggested-action",
            }])
            .build();
        let spinner = adw::Spinner::builder().visible(false).build();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        header.pack_start(&cancel);
        header.pack_end(&unlock);
        header.pack_end(&spinner);

        let description = gtk::Label::builder()
            .label(description)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build();
        let entry = adw::PasswordEntryRow::builder()
            .title(label)
            .activates_default(true)
            .build();
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        list.append(&entry);
        let error = gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .visible(false)
            .css_classes(["error"])
            .build();
        let attempts = gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["dim-label"])
            .build();

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(18)
            .margin_top(12)
            .margin_bottom(24)
            .margin_start(24)
            .margin_end(24)
            .build();
        content.append(&description);
        content.append(&list);
        content.append(&error);
        content.append(&attempts);

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&content));

        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(420)
            .child(&toolbar)
            .default_widget(&unlock)
            .focus_widget(&entry)
            .build();

        let this = Rc::new(Self { dialog, entry, unlock, spinner, error, attempts });
        this.set_attempts(Attempts::Reading);

        cancel.connect_clicked(glib::clone!(
            #[weak(rename_to = dialog)]
            this.dialog,
            move |_| {
                dialog.close();
            }
        ));
        this.unlock.connect_clicked({
            let this = Rc::downgrade(&this);
            move |_| {
                if let Some(this) = this.upgrade() {
                    this.submit(&on_submit);
                }
            }
        });
        this
    }

    pub fn present(&self, parent: &impl IsA<gtk::Widget>) {
        self.dialog.present(Some(parent));
    }

    pub fn close(&self) {
        self.dialog.close();
    }

    pub fn connect_closed(&self, f: impl Fn() + 'static) {
        self.dialog.connect_closed(move |_| f());
    }

    /// Shows the attempts left, and allows an entry only when one is
    /// possible.
    pub fn set_attempts(&self, attempts: Attempts) {
        self.attempts.set_label(&attempts.describe());
        self.attempts.set_css_classes(if attempts.few() { &["warning"] } else { &["dim-label"] });
        let can_try = attempts.allows_entry();
        self.entry.set_sensitive(can_try);
        self.unlock.set_sensitive(can_try);
        if can_try {
            self.entry.grab_focus();
        }
    }

    /// Ends a failed attempt with `message` and the new count.
    pub fn fail(&self, message: &str, attempts: Attempts) {
        self.spinner.set_visible(false);
        self.show_error(message);
        self.set_attempts(attempts);
    }

    fn show_error(&self, message: &str) {
        self.error.set_label(message);
        self.error.set_visible(true);
    }

    fn submit(&self, on_submit: &dyn Fn(Typed) -> Result<(), String>) {
        if !self.unlock.is_sensitive() {
            return;
        }
        // GTK keeps its own copies of what was typed; clear the entry at
        // once so that they do not outlive this call.
        let text = Zeroizing::new(self.entry.text().to_string());
        self.entry.set_text("");
        if text.is_empty() {
            return self.show_error(&gettext("Enter the PIN."));
        }
        match on_submit(text) {
            Ok(()) => {
                self.error.set_visible(false);
                self.entry.set_sensitive(false);
                self.unlock.set_sensitive(false);
                self.spinner.set_visible(true);
            }
            Err(message) => self.show_error(&message),
        }
    }
}

/// Turns what was typed into a FIDO2 PIN, or says why it cannot be one.
pub fn fido_pin(text: &str) -> Result<Pin, String> {
    Pin::new(text).map_err(|error| match error {
        PinError::Empty => gettext("Enter the PIN."),
        PinError::TooShort { min } => format::plural(
            "The PIN has at least {} character.",
            "The PIN has at least {} characters.",
            min as u64,
        ),
        PinError::TooLong => gettext("This PIN is too long."),
        PinError::InvalidCharacter => gettext("This PIN contains a character that is not allowed."),
    })
}
