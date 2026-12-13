// SPDX-License-Identifier: GPL-3.0-or-later

//! Shows new admin keys, and lets them replace the current ones once the
//! user proved they saved them.

use std::rc::Rc;

use adw::prelude::*;
use zeroize::Zeroizing;

use crate::i18n::gettext;

/// The dialog that changes the admin keys of a card.
///
/// It shows three new keys and asks for the DEK back from the user's own
/// copy: only then does the Change button work. The button calls
/// `on_change`, which asks for confirmation and sends the change; the
/// dialog then waits for [`KeyChangeDialog::fail`] or
/// [`KeyChangeDialog::close`].
pub struct KeyChangeDialog {
    dialog: adw::Dialog,
    change: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
}

impl KeyChangeDialog {
    pub fn new(
        keys: &[Zeroizing<String>; 3],
        replaces_initial: bool,
        check_dek: impl Fn(&str) -> bool + 'static,
        on_change: impl Fn() + 'static,
    ) -> Rc<Self> {
        let cancel = gtk::Button::with_mnemonic(&gettext("_Cancel"));
        let change = gtk::Button::builder()
            .label(gettext("_Change Keys"))
            .use_underline(true)
            .sensitive(false)
            .css_classes(["destructive-action"])
            .build();
        let spinner = adw::Spinner::builder().visible(false).build();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();
        header.pack_start(&cancel);
        header.pack_end(&change);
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
            gettext(
                "Sésame made three new random keys. Save them where you keep your passwords before going on: \
                 Sésame does not keep them, and without them this card can no longer be administered.",
            ),
            &[],
        );

        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        for (title, key) in ["ENC", "MAC", "DEK"].iter().zip(keys) {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(*title)
                .subtitle(key.as_str())
                .subtitle_selectable(true)
                .css_classes(["property", "monospace"])
                .build();
            list.append(&row);
        }
        let copy = gtk::Button::builder()
            .label(gettext("C_opy the Keys"))
            .use_underline(true)
            .halign(gtk::Align::Center)
            .css_classes(["pill"])
            .build();
        let text = Zeroizing::new(format!("ENC {}\nMAC {}\nDEK {}\n", *keys[0], *keys[1], *keys[2]));
        copy.connect_clicked(move |button| {
            button.clipboard().set_text(&text);
        });

        let proof = adw::EntryRow::builder().title(gettext("DEK, Pasted From Your Copy")).build();
        let proof_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        proof_list.append(&proof);
        let warning = label(
            if replaces_initial {
                gettext("The factory keys will stop working.")
            } else {
                gettext("The current keys will stop working.")
            },
            &["dim-label"],
        );
        let error = label(String::new(), &["error"]);
        error.set_visible(false);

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
            copy.upcast_ref(),
            proof_list.upcast_ref(),
            warning.upcast_ref(),
            error.upcast_ref(),
        ] {
            content.append(widget);
        }
        let clamp = adw::Clamp::builder().maximum_size(520).child(&content).build();
        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .child(&clamp)
            .build();
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&scrolled));
        let dialog = adw::Dialog::builder()
            .title(gettext("New Admin Keys"))
            .content_width(560)
            .child(&view)
            .build();

        let this = Rc::new(Self { dialog, change, spinner, error });
        proof.connect_changed({
            let change = this.change.clone();
            move |entry| {
                let matches = check_dek(&entry.text());
                change.set_sensitive(matches);
                if matches { entry.add_css_class("success") } else { entry.remove_css_class("success") }
            }
        });
        this.change.connect_clicked(move |_| on_change());
        let weak = Rc::downgrade(&this);
        cancel.connect_clicked(move |_| {
            if let Some(this) = weak.upgrade() {
                this.dialog.close();
            }
        });
        this
    }

    pub fn present(&self, parent: &impl IsA<gtk::Widget>) {
        self.dialog.present(Some(parent));
    }

    pub fn close(&self) {
        self.dialog.force_close();
    }

    pub fn connect_closed(&self, callback: impl Fn() + 'static) {
        self.dialog.connect_closed(move |_| callback());
    }

    /// Shows that the card is being written: the dialog cannot be closed
    /// until it answers.
    pub fn set_busy(&self) {
        self.change.set_sensitive(false);
        self.spinner.set_visible(true);
        self.error.set_visible(false);
        self.dialog.set_can_close(false);
    }

    /// Shows what went wrong. The keys stay on screen, to be saved; the
    /// Change button goes away, as the card's state is no longer the one
    /// the dialog was opened for.
    pub fn fail(&self, message: &str) {
        self.spinner.set_visible(false);
        self.change.set_visible(false);
        self.error.set_label(message);
        self.error.set_visible(true);
        self.dialog.set_can_close(true);
    }
}
