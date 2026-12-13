// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for the admin keys of a card's security domain.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use zeroize::Zeroizing;

use crate::change_pin_dialog::Typed;
use crate::i18n::gettext;

/// The dialog that asks for the three admin keys.
///
/// It sends nothing by itself: it hands what was typed to `on_submit`,
/// once per click, which checks it and sends it, or returns the message to
/// show. Then it waits for [`AdminKeysDialog::fail`] or
/// [`AdminKeysDialog::close`]. The factory keys button only calls
/// `on_test_keys`, which asks for confirmation first.
pub struct AdminKeysDialog {
    dialog: adw::Dialog,
    entries: [adw::PasswordEntryRow; 3],
    unlock: gtk::Button,
    test_keys: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
}

impl AdminKeysDialog {
    pub fn new(
        on_submit: impl Fn([Typed; 3]) -> Result<(), String> + 'static,
        on_test_keys: impl Fn() + 'static,
    ) -> Rc<Self> {
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let unlock = gtk::Button::builder()
            .label(gettext("_Unlock"))
            .use_underline(true)
            .css_classes(["suggested-action"])
            .build();
        let spinner = adw::Spinner::builder().visible(false).build();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        header.pack_start(&cancel);
        header.pack_end(&unlock);
        header.pack_end(&spinner);

        let label = |text: String, classes: &[&str]| {
            gtk::Label::builder()
                .label(text)
                .wrap(true)
                .justify(gtk::Justification::Center)
                .css_classes(classes.to_vec())
                .build()
        };
        let description = label(
            gettext("Three keys given by the seller of the card: 32 characters each, sometimes 48 or 64."),
            &[],
        );
        let entry = |title: &str| {
            adw::PasswordEntryRow::builder()
                .title(title)
                .activates_default(true)
                .build()
        };
        let entries = [entry("ENC"), entry("MAC"), entry(&gettext("DEK (or KEK)"))];
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        for entry in &entries {
            list.append(entry);
        }
        let error = label(String::new(), &["error"]);
        error.set_visible(false);
        let warning = label(
            gettext(
                "One attempt per click. After a few wrong keys, the card may refuse all administration \
                 for good, and it does not say how many attempts are left.",
            ),
            &["dim-label"],
        );
        let test_keys = gtk::Button::builder()
            .label(gettext("Try the Public _Factory Keys…"))
            .use_underline(true)
            .halign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        let forgotten = label(gettext("Forgotten as soon as you leave the applets page."), &["dim-label", "caption"]);

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(18)
            .margin_top(12)
            .margin_bottom(24)
            .margin_start(24)
            .margin_end(24)
            .build();
        for widget in [
            description.upcast_ref::<gtk::Widget>(),
            list.upcast_ref(),
            error.upcast_ref(),
            warning.upcast_ref(),
            test_keys.upcast_ref(),
            forgotten.upcast_ref(),
        ] {
            content.append(widget);
        }

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&content));

        let dialog = adw::Dialog::builder()
            .title(gettext("Admin Keys"))
            .content_width(460)
            .child(&toolbar)
            .default_widget(&unlock)
            .focus_widget(&entries[0])
            .build();

        let this = Rc::new(Self { dialog, entries, unlock, test_keys, spinner, error });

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
        this.test_keys.connect_clicked(move |_| on_test_keys());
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

    /// Shows that the card is being asked.
    pub fn set_busy(&self) {
        self.error.set_visible(false);
        self.set_editable(false);
        self.spinner.set_visible(true);
    }

    /// Ends a failed attempt with `message`.
    pub fn fail(&self, message: &str) {
        self.spinner.set_visible(false);
        self.show_error(message);
        self.set_editable(true);
        self.entries[0].grab_focus();
    }

    fn set_editable(&self, editable: bool) {
        for entry in &self.entries {
            entry.set_sensitive(editable);
        }
        self.unlock.set_sensitive(editable);
        self.test_keys.set_sensitive(editable);
    }

    fn show_error(&self, message: &str) {
        self.error.set_label(message);
        self.error.set_visible(true);
    }

    fn submit(&self, on_submit: &dyn Fn([Typed; 3]) -> Result<(), String>) {
        if !self.unlock.is_sensitive() {
            return;
        }
        // GTK keeps its own copies of what was typed; clear the entries at
        // once so that they do not outlive this call.
        let typed = self.entries.each_ref().map(|entry| Zeroizing::new(entry.text().to_string()));
        for entry in &self.entries {
            entry.set_text("");
        }
        match on_submit(typed) {
            Ok(()) => self.set_busy(),
            Err(message) => {
                self.show_error(&message);
                self.entries[0].grab_focus();
            }
        }
    }
}
