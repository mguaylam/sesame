// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for a new PIN, and for the current one when there is one.

use std::rc::Rc;

use adw::prelude::*;
use ctap2::{Pin, PinError, PinRetries};
use gtk::glib;

use crate::format;
use crate::i18n::gettext;

/// The dialog that sets or changes the PIN.
///
/// It checks what it can before anything reaches the card, then hands
/// the PINs to `on_submit`, which asks for confirmation. It sends nothing
/// by itself.
pub struct ChangePinDialog {
    dialog: adw::Dialog,
    current: Option<adw::PasswordEntryRow>,
    new: adw::PasswordEntryRow,
    repeat: adw::PasswordEntryRow,
    submit: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
    retries: gtk::Label,
    min_length: usize,
}

impl ChangePinDialog {
    /// `changing` is false when the card has no PIN yet.
    pub fn new(changing: bool, min_length: usize, on_submit: impl Fn(Option<Pin>, Pin) + 'static) -> Rc<Self> {
        let (title, action) = if changing {
            (gettext("Change PIN"), gettext("_Change"))
        } else {
            (gettext("Set PIN"), gettext("_Set"))
        };
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let submit = gtk::Button::builder()
            .label(action)
            .use_underline(true)
            .css_classes(["suggested-action"])
            .build();
        let spinner = adw::Spinner::builder().visible(false).build();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        header.pack_start(&cancel);
        header.pack_end(&submit);
        header.pack_end(&spinner);

        let entry = |title: String| {
            adw::PasswordEntryRow::builder()
                .title(title)
                .activates_default(true)
                .build()
        };
        let current = changing.then(|| entry(gettext("Current PIN")));
        let new = entry(gettext("New PIN"));
        let repeat = entry(gettext("Repeat New PIN"));
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        if let Some(current) = &current {
            list.append(current);
        }
        list.append(&new);
        list.append(&repeat);

        let hint = gtk::Label::builder()
            .label(format::plural(
                "The new PIN needs at least {} character.",
                "The new PIN needs at least {} characters.",
                min_length as u64,
            ))
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["dim-label"])
            .build();
        let error = gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .visible(false)
            .css_classes(["error"])
            .build();
        let retries = gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .visible(changing)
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
        content.append(&list);
        content.append(&hint);
        content.append(&error);
        content.append(&retries);

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&content));

        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(420)
            .child(&toolbar)
            .default_widget(&submit)
            .focus_widget(current.as_ref().unwrap_or(&new))
            .build();

        let this = Rc::new(Self { dialog, current, new, repeat, submit, spinner, error, retries, min_length });
        if changing {
            this.set_retries(None);
        }

        cancel.connect_clicked(glib::clone!(
            #[weak(rename_to = dialog)]
            this.dialog,
            move |_| {
                dialog.close();
            }
        ));
        this.submit.connect_clicked({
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

    /// Shows the attempts left before the current PIN is entered, and
    /// allows the change only when an attempt is possible.
    pub fn set_retries(&self, retries: Option<PinRetries>) {
        if self.current.is_none() {
            return;
        }
        let (text, can_try) = match retries {
            None => (gettext("Reading the attempts left…"), false),
            Some(r) if r.retries == 0 => (gettext("The PIN is blocked."), false),
            Some(r) if r.power_cycle_required => (
                gettext("Too many wrong PINs in a row. Remove the card and insert it again to continue."),
                false,
            ),
            Some(r) => (format::plural("{} attempt left", "{} attempts left", r.retries), true),
        };
        self.retries.set_label(&text);
        let few = retries.is_some_and(|r| r.retries <= 3);
        self.retries.set_css_classes(if few { &["warning"] } else { &["dim-label"] });
        self.set_editable(can_try);
    }

    /// Shows that the card is being written to.
    pub fn set_busy(&self) {
        self.error.set_visible(false);
        self.set_editable(false);
        self.spinner.set_visible(true);
    }

    /// Ends a failed change with `message` and the new count.
    pub fn fail(&self, message: &str, retries: Option<PinRetries>) {
        self.spinner.set_visible(false);
        self.show_error(message);
        if self.current.is_some() {
            self.set_retries(retries);
        } else {
            self.set_editable(true);
        }
    }

    fn set_editable(&self, editable: bool) {
        for entry in self.entries() {
            entry.set_sensitive(editable);
        }
        self.submit.set_sensitive(editable);
    }

    fn entries(&self) -> impl Iterator<Item = &adw::PasswordEntryRow> {
        self.current.iter().chain([&self.new, &self.repeat])
    }

    fn show_error(&self, message: &str) {
        self.error.set_label(message);
        self.error.set_visible(true);
    }

    fn submit(&self, on_submit: &dyn Fn(Option<Pin>, Pin)) {
        if !self.submit.is_sensitive() {
            return;
        }
        // Read every entry, then clear them all at once, whatever happens
        // next: GTK keeps copies of what was typed.
        let current = self.current.as_ref().map(|entry| entry.text());
        let (new, repeat) = (self.new.text(), self.repeat.text());
        for entry in self.entries() {
            entry.set_text("");
        }

        if new != repeat {
            self.show_error(&gettext("The new PINs do not match."));
            return;
        }
        let checked = Pin::new(new.as_str()).and_then(|pin| pin.check_new(self.min_length).map(|()| pin));
        let new = match checked {
            Ok(pin) => pin,
            Err(error) => return self.show_error(&new_pin_message(error, self.min_length)),
        };
        let current = match current.as_deref().map(Pin::new).transpose() {
            Ok(current) => current,
            Err(PinError::Empty) => return self.show_error(&gettext("Enter the current PIN.")),
            Err(_) => return self.show_error(&gettext("The current PIN is not valid.")),
        };
        self.error.set_visible(false);
        if let Some(first) = self.entries().next() {
            first.grab_focus();
        }
        on_submit(current, new);
    }
}

fn new_pin_message(error: PinError, min_length: usize) -> String {
    match error {
        PinError::Empty => gettext("Enter a new PIN."),
        PinError::TooShort { .. } => format::plural(
            "The new PIN needs at least {} character.",
            "The new PIN needs at least {} characters.",
            min_length as u64,
        ),
        PinError::TooLong => gettext("This PIN is too long."),
        PinError::InvalidCharacter => gettext("This PIN contains a character that is not allowed."),
    }
}
