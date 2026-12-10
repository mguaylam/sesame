// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for a new PIN, and for the current one (or another secret that
//! authorizes the change) when there is one.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use zeroize::Zeroizing;

use crate::format;
use crate::i18n::gettext;

/// The words of one kind of PIN change.
pub struct DialogSpec {
    pub title: String,
    /// The label of the affirmative button, with a mnemonic.
    pub action: String,
    /// The label of the field for the secret that authorizes the change,
    /// or `None` when there is none (setting a first PIN).
    pub current_label: Option<String>,
    pub new_label: String,
    pub repeat_label: String,
    /// What a new PIN must look like.
    pub hint: String,
}

/// The attempts left for the secret typed in the first field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempts {
    /// Being read.
    Reading,
    /// This many.
    Left(u64),
    /// The card does not tell without a try.
    NotReported,
    /// No attempt left.
    Blocked,
    /// The card must be removed and inserted again first.
    Suspended,
    /// Nothing is typed in a first field: no attempt is at stake.
    NotNeeded,
}

impl Attempts {
    pub fn allows_entry(self) -> bool {
        matches!(self, Self::Left(_) | Self::NotReported | Self::NotNeeded)
    }

    /// What a dialog says about the attempts before an entry.
    pub fn describe(self) -> String {
        match self {
            Self::Reading => gettext("Reading the attempts left…"),
            Self::Left(n) => format::plural("{} attempt left", "{} attempts left", n),
            Self::NotReported => gettext("The card does not report how many attempts are left."),
            Self::Blocked => gettext("Blocked: no attempt left."),
            Self::Suspended => {
                gettext("Too many wrong PINs in a row. Remove the card and insert it again to continue.")
            }
            Self::NotNeeded => String::new(),
        }
    }

    /// Whether to warn that few attempts are left.
    pub fn few(self) -> bool {
        matches!(self, Self::Left(n) if n <= 3)
    }
}

/// Typed text, wiped when dropped.
pub type Typed = Zeroizing<String>;

/// The dialog that sets or changes a PIN.
///
/// It checks that the new PIN was typed twice the same, hands the texts to
/// `on_submit` and shows the message it returns on failure. It sends
/// nothing by itself: `on_submit` validates, then asks for confirmation.
pub struct ChangePinDialog {
    dialog: adw::Dialog,
    current: Option<adw::PasswordEntryRow>,
    new: adw::PasswordEntryRow,
    repeat: adw::PasswordEntryRow,
    submit: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
    attempts: gtk::Label,
    state: std::cell::Cell<Attempts>,
}

impl ChangePinDialog {
    pub fn new(spec: DialogSpec, on_submit: impl Fn(Option<Typed>, Typed) -> Result<(), String> + 'static) -> Rc<Self> {
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let submit = gtk::Button::builder()
            .label(spec.action)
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
        let current = spec.current_label.map(entry);
        let new = entry(spec.new_label);
        let repeat = entry(spec.repeat_label);
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        if let Some(current) = &current {
            list.append(current);
        }
        list.append(&new);
        list.append(&repeat);

        let label = |classes: &[&str]| {
            gtk::Label::builder()
                .wrap(true)
                .justify(gtk::Justification::Center)
                .css_classes(classes.to_vec())
                .build()
        };
        let hint = label(&["dim-label"]);
        hint.set_label(&spec.hint);
        let error = label(&["error"]);
        error.set_visible(false);
        let attempts = label(&["dim-label"]);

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
        content.append(&attempts);

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&content));

        let dialog = adw::Dialog::builder()
            .title(spec.title)
            .content_width(420)
            .child(&toolbar)
            .default_widget(&submit)
            .focus_widget(current.as_ref().unwrap_or(&new))
            .build();

        let this = Rc::new(Self {
            dialog,
            current,
            new,
            repeat,
            submit,
            spinner,
            error,
            attempts,
            state: std::cell::Cell::new(Attempts::Reading),
        });
        this.set_attempts(if this.current.is_some() { Attempts::Reading } else { Attempts::NotNeeded });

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

    /// Shows the attempts left before anything is typed, and allows an
    /// entry only when one is possible.
    pub fn set_attempts(&self, attempts: Attempts) {
        self.state.set(attempts);
        let text = attempts.describe();
        self.attempts.set_label(&text);
        self.attempts.set_visible(!text.is_empty());
        self.attempts.set_css_classes(if attempts.few() { &["warning"] } else { &["dim-label"] });
        self.set_editable(attempts.allows_entry());
    }

    /// Shows that the card is being written to.
    pub fn set_busy(&self) {
        self.error.set_visible(false);
        self.set_editable(false);
        self.spinner.set_visible(true);
    }

    /// Ends a failed change with `message` and the new count.
    pub fn fail(&self, message: &str, attempts: Attempts) {
        self.spinner.set_visible(false);
        self.show_error(message);
        self.set_attempts(attempts);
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

    fn submit(&self, on_submit: &dyn Fn(Option<Typed>, Typed) -> Result<(), String>) {
        if !self.submit.is_sensitive() {
            return;
        }
        // Read every entry, then clear them all at once, whatever happens
        // next: GTK keeps copies of what was typed.
        let current = self.current.as_ref().map(|entry| Zeroizing::new(entry.text().to_string()));
        let new = Zeroizing::new(self.new.text().to_string());
        let repeat = Zeroizing::new(self.repeat.text().to_string());
        for entry in self.entries() {
            entry.set_text("");
        }
        if let Some(first) = self.entries().next() {
            first.grab_focus();
        }

        if current.as_ref().is_some_and(|c| c.is_empty()) {
            return self.show_error(&gettext("Fill in every field."));
        }
        if new.is_empty() {
            return self.show_error(&gettext("Enter a new PIN."));
        }
        if *new != *repeat {
            return self.show_error(&gettext("The new PINs do not match."));
        }
        drop(repeat);
        self.error.set_visible(false);
        if let Err(message) = on_submit(current, new) {
            self.show_error(&message);
        }
    }
}
