// SPDX-License-Identifier: GPL-3.0-or-later

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gio, glib};

use crate::config::{APP_ID, VERSION};
use crate::i18n::gettext;
use crate::window::SesameWindow;

mod imp {
    use super::*;

    #[derive(Debug, Default)]
    pub struct SesameApplication;

    #[glib::object_subclass]
    impl ObjectSubclass for SesameApplication {
        const NAME: &'static str = "SesameApplication";
        type Type = super::SesameApplication;
        type ParentType = adw::Application;
    }

    impl ObjectImpl for SesameApplication {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            obj.setup_actions();
            obj.set_accels_for_action("app.quit", &["<Control>q"]);
            obj.set_accels_for_action("window.close", &["<Control>w"]);
        }
    }

    impl ApplicationImpl for SesameApplication {
        fn activate(&self) {
            let app = self.obj();
            let window = app
                .active_window()
                .unwrap_or_else(|| SesameWindow::new(&*app).upcast());
            window.present();
        }
    }

    impl GtkApplicationImpl for SesameApplication {}
    impl AdwApplicationImpl for SesameApplication {}
}

glib::wrapper! {
    pub struct SesameApplication(ObjectSubclass<imp::SesameApplication>)
        @extends gio::Application, gtk::Application, adw::Application,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl SesameApplication {
    pub fn new(application_id: &str) -> Self {
        glib::Object::builder()
            .property("application-id", application_id)
            .property("resource-base-path", "/io/github/mguaylam/Sesame")
            .build()
    }

    fn setup_actions(&self) {
        let quit = gio::ActionEntry::builder("quit")
            .activate(|app: &Self, _, _| app.quit())
            .build();
        let about = gio::ActionEntry::builder("about")
            .activate(|app: &Self, _, _| app.show_about())
            .build();
        self.add_action_entries([quit, about]);
    }

    fn show_about(&self) {
        let about = adw::AboutDialog::builder()
            .application_name("Sésame")
            .application_icon(APP_ID)
            .version(VERSION)
            .comments(gettext("Manage the PIN and passkeys of your FIDO2 security keys"))
            .developer_name("Michaël Guay-Lambert")
            .copyright("© 2026 Michaël Guay-Lambert")
            .license_type(gtk::License::Gpl30)
            // Translators: replace with your name, one per line.
            .translator_credits(gettext("translator-credits"))
            .build();
        about.present(self.active_window().as_ref());
    }
}
