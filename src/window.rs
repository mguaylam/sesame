// SPDX-License-Identifier: GPL-3.0-or-later

use adw::subclass::prelude::*;
use gtk::prelude::*;
use gtk::{gio, glib};

use crate::config::APP_ID;

mod imp {
    use std::cell::OnceCell;

    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/mguaylam/Sesame/ui/window.ui")]
    pub struct SesameWindow {
        pub settings: OnceCell<gio::Settings>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SesameWindow {
        const NAME: &'static str = "SesameWindow";
        type Type = super::SesameWindow;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for SesameWindow {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().restore_window_state();
        }
    }

    impl WidgetImpl for SesameWindow {}
    impl WindowImpl for SesameWindow {}
    impl ApplicationWindowImpl for SesameWindow {}
    impl AdwApplicationWindowImpl for SesameWindow {}
}

glib::wrapper! {
    pub struct SesameWindow(ObjectSubclass<imp::SesameWindow>)
        @extends gtk::Widget, gtk::Window, gtk::ApplicationWindow, adw::ApplicationWindow,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
                    gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl SesameWindow {
    pub fn new(application: &impl IsA<gtk::Application>) -> Self {
        glib::Object::builder()
            .property("application", application)
            .build()
    }

    /// Restores the window size from GSettings and keeps it in sync.
    fn restore_window_state(&self) {
        let settings = gio::Settings::new(APP_ID);
        settings.bind("window-width", self, "default-width").build();
        settings.bind("window-height", self, "default-height").build();
        settings.bind("window-maximized", self, "maximized").build();
        self.imp()
            .settings
            .set(settings)
            .expect("settings are set once");
    }
}
