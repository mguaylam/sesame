// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for the PIN, always showing the attempts left before an entry.

use std::rc::Rc;

use adw::prelude::*;
use ctap2::{Pin, PinError, PinRetries};
use gtk::glib;

use crate::i18n::{gettext, ngettext};

/// What the dialog is for.
pub enum Purpose {
    /// Show the passkeys.
    Unlock,
    /// Delete a passkey the user already approved deleting.
    Delete,
}

/// The dialog that asks for the PIN of a card.
///
/// It sends nothing by itself: it hands the PIN to `on_submit`, once per
/// click, and waits for [`PinDialog::fail`] or [`PinDialog::close`].
pub struct PinDialog {
    dialog: adw::Dialog,
    entry: adw::PasswordEntryRow,
    unlock: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
    retries: gtk::Label,
}

impl PinDialog {
    pub fn new(purpose: Purpose, on_submit: impl Fn(Pin) + 'static) -> Rc<Self> {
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
        };
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let unlock = gtk::Button::builder()
            .label(action)
            .use_underline(true)
            .sensitive(false)
            .css_classes([match purpose {
                Purpose::Unlock => "suggested-action",
                Purpose::Delete => "destructive-action",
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
            .title(gettext("PIN"))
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
        let retries = gtk::Label::builder()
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
        content.append(&retries);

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

        let this = Rc::new(Self { dialog, entry, unlock, spinner, error, retries });
        this.set_retries(None);

        cancel.connect_clicked(glib::clone!(
            #[weak(rename_to = dialog)]
            this.dialog,
            move |_| {
                dialog.close();
            }
        ));
        let on_submit = Rc::new(on_submit);
        this.unlock.connect_clicked({
            let this = Rc::downgrade(&this);
            move |_| {
                if let Some(this) = this.upgrade() {
                    this.submit(&*on_submit);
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
    /// possible. `None` means the count is not known yet.
    pub fn set_retries(&self, retries: Option<PinRetries>) {
        let (text, can_try) = match retries {
            None => (gettext("Reading the attempts left…"), false),
            Some(r) if r.retries == 0 => (gettext("The PIN is blocked."), false),
            Some(r) if r.power_cycle_required => (
                gettext("Too many wrong PINs in a row. Remove the card and insert it again to continue."),
                false,
            ),
            Some(r) => {
                let n = u32::try_from(r.retries).unwrap_or(u32::MAX);
                let text = ngettext("{} attempt left", "{} attempts left", n).replace("{}", &n.to_string());
                (text, true)
            }
        };
        self.retries.set_label(&text);
        let few = retries.is_some_and(|r| r.retries <= 3);
        self.retries.set_css_classes(if few { &["warning"] } else { &["dim-label"] });
        self.entry.set_sensitive(can_try);
        self.unlock.set_sensitive(can_try);
        if can_try {
            self.entry.grab_focus();
        }
    }

    /// Ends a failed attempt with `message` and the new count.
    pub fn fail(&self, message: &str, retries: Option<PinRetries>) {
        self.spinner.set_visible(false);
        self.error.set_label(message);
        self.error.set_visible(true);
        self.set_retries(retries);
    }

    fn submit(&self, on_submit: &dyn Fn(Pin)) {
        if !self.unlock.is_sensitive() {
            return;
        }
        // GTK keeps its own copies of what was typed; clear the entry at
        // once so that they do not outlive this call.
        let text = self.entry.text();
        self.entry.set_text("");
        let pin = Pin::new(text.as_str());
        drop(text);
        match pin {
            Ok(pin) => {
                self.error.set_visible(false);
                self.entry.set_sensitive(false);
                self.unlock.set_sensitive(false);
                self.spinner.set_visible(true);
                on_submit(pin);
            }
            Err(error) => {
                self.error.set_label(&pin_error_message(error));
                self.error.set_visible(true);
            }
        }
    }
}

fn pin_error_message(error: PinError) -> String {
    match error {
        PinError::Empty => gettext("Enter the PIN."),
        PinError::TooShort { min } => {
            let n = u32::try_from(min).unwrap_or(u32::MAX);
            ngettext("The PIN has at least {} character.", "The PIN has at least {} characters.", n)
                .replace("{}", &n.to_string())
        }
        PinError::TooLong => gettext("This PIN is too long."),
        PinError::InvalidCharacter => gettext("This PIN contains a character that is not allowed."),
    }
}
