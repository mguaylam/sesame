// Sésame — manage the PIN and passkeys of FIDO2 security keys.
// Copyright (C) 2026 Michaël Guay-Lambert
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option)
// any later version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
// more details.
//
// You should have received a copy of the GNU General Public License along
// with this program. If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: GPL-3.0-or-later

mod admin_keys_dialog;
mod applet_file_dialog;
mod application;
mod applets;
mod card_pins;
mod catalogue;
mod change_pin_dialog;
mod config;
mod confirm;
mod demo;
mod device;
mod format;
mod i18n;
mod key_change_dialog;
mod pin_dialog;
mod service;
mod space_bar;
mod window;

use gtk::prelude::*;
use gtk::{gio, glib};

use crate::application::SesameApplication;

fn main() -> glib::ExitCode {
    i18n::init(config::GETTEXT_PACKAGE, config::LOCALEDIR);

    let resources = gio::Resource::load(config::RESOURCES_FILE).expect("Could not load resources");
    gio::resources_register(&resources);

    glib::set_application_name("Sésame");

    SesameApplication::new(config::APP_ID).run()
}
