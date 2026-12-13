// SPDX-License-Identifier: GPL-3.0-or-later

//! Shows an applet file that Sésame recognized, and whether it can go on
//! the card.

use std::rc::Rc;

use adw::prelude::*;
use globalplatform::CapFile;
use globalplatform::compat::{self, Finding, Level};

use crate::applets;
use crate::catalogue::Entry;
use crate::i18n::gettext;

/// The dialog about an applet file.
///
/// Its Install button, offered only when nothing blocks, calls
/// `on_install`, which asks for confirmation and sends the request. The
/// dialog then waits for [`AppletFileDialog::fail`] or
/// [`AppletFileDialog::close`].
pub struct AppletFileDialog {
    dialog: adw::Dialog,
    install: gtk::Button,
    spinner: adw::Spinner,
    error: gtk::Label,
}

impl AppletFileDialog {
    pub fn new(entry: &Entry, cap: &CapFile, findings: &[Finding], on_install: impl Fn() + 'static) -> Rc<Self> {
        let header = adw::HeaderBar::new();
        let install = gtk::Button::builder()
            .label(gettext("_Install"))
            .use_underline(true)
            .css_classes(["suggested-action"])
            .visible(compat::overall(findings) != Level::Blocking)
            .build();
        let spinner = adw::Spinner::builder().visible(false).build();
        header.pack_end(&install);
        header.pack_end(&spinner);
        let page = adw::PreferencesPage::new();

        let (icon, class, title, description) = match compat::overall(findings) {
            Level::Met => (
                "object-select-symbolic",
                "success",
                gettext("Fits This Card"),
                gettext("The card has everything this applet needs. The card still decides when it is loaded."),
            ),
            Level::Unknown => (
                "dialog-question-symbolic",
                "warning",
                gettext("Might Fit This Card"),
                gettext("Not everything this applet needs could be checked. Only loading it will tell."),
            ),
            Level::Blocking => (
                "dialog-error-symbolic",
                "error",
                gettext("Does Not Fit This Card"),
                gettext("Sésame will not try to load it: the card would refuse it."),
            ),
        };
        let status = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(6).build();
        status.append(&gtk::Image::builder().icon_name(icon).pixel_size(48).css_classes([class]).build());
        let label = |text: String, classes: &[&str]| {
            gtk::Label::builder()
                .label(text)
                .wrap(true)
                .justify(gtk::Justification::Center)
                .css_classes(classes.to_vec())
                .build()
        };
        status.append(&label(title, &["title-2"]));
        status.append(&label(description, &["dim-label"]));
        let error = label(String::new(), &["error"]);
        error.set_visible(false);
        status.append(&error);
        let status_group = adw::PreferencesGroup::new();
        status_group.add(&status);
        page.add(&status_group);

        let about = adw::PreferencesGroup::new();
        let property = |title: String, value: String| {
            adw::ActionRow::builder()
                .use_markup(false)
                .title(title)
                .subtitle(value)
                .subtitle_selectable(true)
                .css_classes(["property"])
                .build()
        };
        about.add(&property(gettext("For"), entry.known.purpose()));
        about.add(&property(gettext("Release"), entry.version.to_owned()));
        if let Some(variant) = &entry.variant {
            about.add(&property(gettext("Variant"), applets::variant_text(variant)));
        }
        let (major, minor) = cap.package.version;
        about.add(&property(
            gettext("Package"),
            gettext("{aid}, version {version}")
                .replace("{aid}", &applets::hex(&cap.package.aid))
                .replace("{version}", &format!("{major}.{minor}")),
        ));
        about.add(&property(gettext("Size Once Installed"), applets::installed_size_text(entry, cap)));
        if let Some(java_card) = cap.imported_version(&applets::FRAMEWORK).and_then(applets::java_card_of_framework) {
            about.add(&property(gettext("Needs"), gettext("Java Card {} or later").replace("{}", java_card)));
        }
        page.add(&about);

        let checks = adw::PreferencesGroup::builder().title(gettext("Checks")).build();
        for finding in findings {
            let (title, subtitle) = applets::finding_text(finding);
            let row = adw::ActionRow::builder().use_markup(false).title(title).subtitle(subtitle).build();
            let (icon, class) = match finding.level() {
                Level::Met => ("object-select-symbolic", "success"),
                Level::Unknown => ("dialog-question-symbolic", "warning"),
                Level::Blocking => ("dialog-error-symbolic", "error"),
            };
            row.add_prefix(&gtk::Image::builder().icon_name(icon).css_classes([class]).build());
            checks.add(&row);
        }
        page.add(&checks);

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&page));
        let dialog = adw::Dialog::builder()
            .title(entry.name)
            .content_width(480)
            .content_height(640)
            .child(&view)
            .build();
        let this = Rc::new(Self { dialog, install, spinner, error });
        this.install.connect_clicked(move |_| on_install());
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
        self.install.set_sensitive(false);
        self.spinner.set_visible(true);
        self.error.set_visible(false);
        self.dialog.set_can_close(false);
    }

    /// Shows why the installation failed. The checks no longer hold once
    /// the card was written to, so the Install button goes away: trying
    /// again means opening the file again.
    pub fn fail(&self, message: &str) {
        self.spinner.set_visible(false);
        self.install.set_visible(false);
        self.error.set_label(message);
        self.error.set_visible(true);
        self.dialog.set_can_close(true);
    }
}
