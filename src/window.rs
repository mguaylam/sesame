// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use ctap2::hid::HidDevice;
use ctap2::pcsc::Reader;
use ctap2::{AuthenticatorInfo, CredentialId, Pin, PinRetries};
use globalplatform::info::{KeyKind, Reported};
use globalplatform::cap::MAX_FILE_SIZE;
use globalplatform::{AdminView, CapError, CapFile, CardInfo, Protocol, StaticKeys, compat, install, key_change};
use zeroize::Zeroizing;
use gtk::{gio, glib};
use iso7816::Secret;

use crate::admin_keys_dialog::AdminKeysDialog;
use crate::applet_file_dialog::AppletFileDialog;
use crate::key_change_dialog::KeyChangeDialog;
use crate::{applets, catalogue};
use crate::card_pins::{self, CardApps, CardPinKind};
use crate::change_pin_dialog::{Attempts, ChangePinDialog, Typed};
use crate::config::APP_ID;
use crate::catalogue::Factory;
use crate::confirm::{
    self, AlwaysUvChange, AppletInstall, AppletRemoval, CardPinWrite, KeyChange, Confirmed, Deletion, PinChange, Question, SignaturePinChange, TestKeyTrial,
};
use crate::device::DeviceId;
use crate::format;
use crate::i18n::gettext;
use crate::pin_dialog::{self, PinDialog, Purpose};
use crate::service::{Event, Operation, Passkeys, Request, Service};
use crate::space_bar::{Segment, SpaceBar};

/// A security key, as the window knows it.
struct Device {
    device_id: DeviceId,
    /// The name shown for it.
    title: String,
    /// The answer to reset of a card; empty for USB keys.
    atr: Vec<u8>,
    /// Whether another application held the card exclusively, as of the
    /// last reader event.
    exclusive: bool,
    /// Whether this is a USB key that a program emulates, such as
    /// fido2-hid-bridge for a card.
    emulated: bool,
    /// Whether this emulated key was found to be a card that is also
    /// listed. It then stays hidden: without the card it has nothing
    /// behind it.
    bridged: bool,
    /// Whether reading it waits until the cards are read: an emulated key
    /// may be a bridge to one of them, and reading it first would hold
    /// the card up.
    deferred: bool,
    /// When an emulated key was last read. It shows only after a grace
    /// period, in case the card it bridges is about to be listed or read.
    ready_at: Option<Instant>,
    row: adw::ActionRow,
    state: DeviceState,
}

/// A passkey on screen, with what it takes to remove it.
struct PasskeyRow {
    credential: CredentialId,
    row: adw::ActionRow,
    group: adw::PreferencesGroup,
}

/// An approved change of setting, waiting for a PIN.
enum PendingSetting {
    AlwaysUv(Confirmed<AlwaysUvChange>),
    SignaturePin(Confirmed<SignaturePinChange>),
}

impl PendingSetting {
    fn device_id(&self) -> &DeviceId {
        match self {
            Self::AlwaysUv(change) => &change.get().device_id,
            Self::SignaturePin(change) => &change.get().device_id,
        }
    }
}

enum DeviceState {
    Opening,
    /// `info` is `None` for a card without FIDO. `admin` is what the
    /// card's security domain lets anyone read, if it has one.
    Ready {
        info: Option<Box<AuthenticatorInfo>>,
        retries: Option<PinRetries>,
        apps: CardApps,
        admin: Option<Box<CardInfo>>,
    },
    Failed { message: String },
}

mod imp {
    use std::cell::{Cell, OnceCell, RefCell};

    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/mguaylam/Sesame/ui/window.ui")]
    pub struct SesameWindow {
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub split_view: TemplateChild<adw::NavigationSplitView>,
        #[template_child]
        pub device_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub device_view: TemplateChild<adw::NavigationView>,
        #[template_child]
        pub overview_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub overview_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub empty_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub message_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub fido_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub pin_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub pin_row_arrow: TemplateChild<gtk::Image>,
        #[template_child]
        pub overview_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub passkeys_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub passkeys_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub always_uv_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub openpgp_signature_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub openpgp_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub openpgp_user_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub openpgp_admin_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub openpgp_unblock_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub piv_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub piv_pin_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub piv_puk_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub piv_unblock_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub versions_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub storage_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub algorithms_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub extensions_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub aaguid_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub firmware_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub reader_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub admin_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub blank_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub content_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub chip_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub java_card_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub administration_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub applets_nav_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub applets_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub install_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub space_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub space_box: TemplateChild<gtk::Box>,
        #[template_child]
        pub ram_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub ram_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub installed_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub available_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub packages_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub keys_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub keyset_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub change_keys_row: TemplateChild<adw::ButtonRow>,
        #[template_child]
        pub passkeys_nav_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub passkeys_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub passkeys_page: TemplateChild<adw::PreferencesPage>,

        pub settings: OnceCell<gio::Settings>,
        pub service: RefCell<Option<Service>>,
        pub(super) devices: RefCell<Vec<Device>>,
        pub selected: RefCell<Option<DeviceId>>,
        pub service_unavailable: Cell<bool>,
        /// The open PIN dialog and the device it is for.
        pub pin_dialog: RefCell<Option<(DeviceId, Rc<PinDialog>)>>,
        /// The device whose passkeys are on screen, if any.
        pub unlocked: RefCell<Option<DeviceId>>,
        pub passkey_groups: RefCell<Vec<adw::PreferencesGroup>>,
        pub(super) passkey_rows: RefCell<Vec<PasskeyRow>>,
        /// Room left for passkeys, as last reported. Deleting only adds
        /// room, so it stays a valid lower bound.
        pub room: Cell<Option<u64>>,
        /// The open set-or-change PIN dialog and its device.
        pub change_dialog: RefCell<Option<(DeviceId, Rc<ChangePinDialog>)>>,
        /// The open OpenPGP or PIV PIN dialog, its device and what it
        /// changes.
        pub card_dialog: RefCell<Option<(DeviceId, CardPinKind, Rc<ChangePinDialog>)>>,
        /// An approved change of setting waiting for a PIN, asked for in
        /// `pin_dialog`.
        pub(super) pending_setting: RefCell<Option<PendingSetting>>,
        /// Set while the switches are moved to match the card, so that
        /// this is not taken for a click.
        pub syncing: Cell<bool>,
        /// Whether the first list of readers arrived: until then, a card
        /// that an emulated key bridges may not be listed yet.
        pub readers_known: Cell<bool>,
        /// An approved deletion waiting for the PIN.
        pub pending_deletion: RefCell<Option<Confirmed<Deletion>>>,
        /// The open admin keys dialog and its device.
        pub admin_dialog: RefCell<Option<(DeviceId, Rc<AdminKeysDialog>)>>,
        pub applet_dialog: RefCell<Option<(DeviceId, Rc<AppletFileDialog>)>>,
        /// Whether the card was written to since it was unlocked: its page
        /// is read again when the keys are forgotten.
        pub card_changed: Cell<bool>,
        pub key_dialog: RefCell<Option<(DeviceId, Rc<KeyChangeDialog>)>>,
        /// The length of the admin keys that unlocked the card, in bytes.
        pub admin_key_length: Cell<usize>,
        /// Whether the card took new keys without proving them: closing the
        /// key dialog then leaves the applets page.
        pub keys_unverified: Cell<bool>,
        /// The card whose content is on the applets page, as last read.
        pub admin_view: RefCell<Option<(DeviceId, Box<AdminView>)>>,
        /// The rows filled in from the registry, to remove on the next
        /// read.
        pub admin_rows: RefCell<Vec<(adw::PreferencesGroup, gtk::Widget)>>,
        pub space_bar: OnceCell<SpaceBar>,
        pub space_text: OnceCell<(gtk::Label, gtk::Label, gtk::Label)>,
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
            let obj = self.obj();
            obj.restore_window_state();
            obj.connect_signals();
            obj.start_service();
        }
    }

    impl WidgetImpl for SesameWindow {}

    impl WindowImpl for SesameWindow {
        fn close_request(&self) -> glib::Propagation {
            // Stop the threads now: this disconnects every card and wipes
            // every PIN token before the window goes away.
            self.service.take();
            self.parent_close_request()
        }
    }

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

    fn connect_signals(&self) {
        let imp = self.imp();
        imp.device_list.connect_row_selected(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, row| window.select_row(row)
        ));
        // A click on the row that is already selected selects nothing new,
        // but must still open the card on a narrow window.
        imp.device_list.connect_row_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, row| window.select_row(Some(row))
        ));
        imp.passkeys_row.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.ask_for_pin()
        ));
        imp.install_button.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.choose_applet_file()
        ));
        imp.content_row.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.ask_for_admin_keys()
        ));
        imp.change_keys_row.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.ask_for_new_keys()
        ));
        imp.pin_row.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.ask_for_new_pin()
        ));
        for (row, kind) in [
            (&imp.openpgp_user_row, CardPinKind::OpenPgpUser),
            (&imp.openpgp_admin_row, CardPinKind::OpenPgpAdmin),
            (&imp.openpgp_unblock_row, CardPinKind::OpenPgpUnblock),
            (&imp.piv_pin_row, CardPinKind::PivPin),
            (&imp.piv_puk_row, CardPinKind::PivPuk),
            (&imp.piv_unblock_row, CardPinKind::PivUnblock),
        ] {
            row.connect_activated(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.ask_for_card_pin(kind)
            ));
        }
        imp.always_uv_row.connect_active_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.always_uv_toggled()
        ));
        imp.openpgp_signature_row.connect_active_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.signature_pin_toggled()
        ));
        imp.device_view.connect_popped(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, page| {
                if page == &*window.imp().passkeys_nav_page {
                    window.lock();
                }
                if page == &*window.imp().applets_nav_page {
                    window.forget_admin();
                }
            }
        ));
    }

    fn start_service(&self) {
        let (service, events) = Service::start();
        self.imp().service.replace(Some(service));
        // Hold the window weakly, so that the loop never keeps it alive.
        let window = self.downgrade();
        glib::spawn_future_local(async move {
            while let Ok(event) = events.recv().await {
                let Some(window) = window.upgrade() else { break };
                window.handle(event);
            }
        });
    }

    fn send(&self, request: Request) {
        if let Some(service) = self.imp().service.borrow().as_ref() {
            service.send(request);
        }
    }

    fn handle(&self, event: Event) {
        match event {
            Event::Readers(readers) => self.update_readers(readers),
            Event::HidDevices(keys) => self.update_hid(keys),
            Event::ServiceUnavailable => self.service_unavailable(),
            Event::Opened { device_id, info, retries, apps, admin } => {
                self.set_state(&device_id, DeviceState::Ready { info, retries, apps, admin });
            }
            Event::AdminUnlocked { device_id, view } => {
                if let Some(dialog) = self.admin_dialog_for(&device_id) {
                    dialog.close();
                } else if self.imp().admin_view.borrow().as_ref().is_none_or(|(id, _)| *id != device_id) {
                    // The dialog was cancelled while the card was busy.
                    self.send(Request::AdminForget(device_id));
                    return;
                }
                self.show_admin_view(device_id, view);
            }
            Event::AppletInstalled { device_id, entry, view } => {
                self.set_writing(false);
                self.imp().card_changed.set(true);
                if let Some(dialog) = self.applet_dialog_for(&device_id) {
                    dialog.close();
                }
                if self.imp().admin_view.borrow().as_ref().is_some_and(|(id, _)| *id == device_id) {
                    self.show_admin_view(device_id, view);
                }
                self.invite_to_change_factory_state(entry);
            }
            Event::AppletInstallFailed { device_id, entry, failure } => {
                self.set_writing(false);
                if failure.step == install::Step::Refresh {
                    // Installed, but the card could not be read again.
                    if let Some(dialog) = self.applet_dialog_for(&device_id) {
                        dialog.close();
                    }
                    self.imp().card_changed.set(true);
                    self.toast(&gettext("{} was installed, but the card could not be read again.").replace("{}", entry.name));
                    self.imp().device_view.pop_to_tag("overview");
                    return;
                }
                if failure.cleanup != install::Cleanup::NotNeeded {
                    self.imp().card_changed.set(true);
                }
                let message = applets::install_failure_message(&failure);
                match self.applet_dialog_for(&device_id) {
                    Some(dialog) => dialog.fail(&message),
                    None => self.toast(&message),
                }
            }
            Event::AdminKeysChanged { device_id, view, old_set_remains } => {
                self.set_writing(false);
                self.imp().card_changed.set(true);
                if let Some(dialog) = self.key_dialog_for(&device_id) {
                    dialog.close();
                }
                if self.imp().admin_view.borrow().as_ref().is_some_and(|(id, _)| *id == device_id) {
                    self.show_admin_view(device_id, view);
                }
                if old_set_remains {
                    let dialog = adw::AlertDialog::builder()
                        .heading(gettext("Factory Keys Still Work"))
                        .body(gettext(
                            "The card kept its factory key set beside the new one: anyone with the public factory \
                             keys can still administer it.",
                        ))
                        .build();
                    dialog.add_response("close", &gettext("_Close"));
                    dialog.present(Some(self));
                } else {
                    self.toast(&gettext("The admin keys were changed. Use the new ones from now on."));
                }
            }
            Event::AdminKeysChangeFailed { device_id, failure } => {
                self.set_writing(false);
                let message = match &failure {
                    key_change::Failure::NothingChanged(error) => format!(
                        "{} {}",
                        applets::error_message(error),
                        gettext("Nothing was changed: the current keys still work.")
                    ),
                    key_change::Failure::Unverified(error) => {
                        self.imp().keys_unverified.set(true);
                        self.imp().card_changed.set(true);
                        format!(
                            "{} {}",
                            gettext(
                                "The card took the new keys, but they could not be proved. Keep both the old and \
                                 the new keys, and unlock the card again with the new ones.",
                            ),
                            applets::error_message(error)
                        )
                    }
                };
                match self.key_dialog_for(&device_id) {
                    Some(dialog) => dialog.fail(&message),
                    None => self.toast(&message),
                }
                if self.key_dialog_for(&device_id).is_none() && self.imp().keys_unverified.take() {
                    self.imp().device_view.pop_to_tag("overview");
                }
            }
            Event::AppletRemoved { device_id, name, view } => {
                self.set_writing(false);
                self.imp().card_changed.set(true);
                if self.imp().admin_view.borrow().as_ref().is_some_and(|(id, _)| *id == device_id) {
                    self.show_admin_view(device_id, view);
                }
                self.toast(&gettext("{} was removed.").replace("{}", &name));
            }
            Event::AppletRemovalFailed { name, error, .. } => {
                self.set_writing(false);
                let reason = match error {
                    globalplatform::Error::StatusWord(0x6985) => {
                        gettext("The card refused: another package may still need it.")
                    }
                    other => applets::error_message(&other),
                };
                self.toast(&gettext("{name} was not removed. {reason}").replace("{name}", &name).replace("{reason}", &reason));
            }
            Event::AdminFailed { device_id, error } => {
                let message = applets::error_message(&error);
                match self.admin_dialog_for(&device_id) {
                    Some(dialog) => dialog.fail(&message),
                    None => {
                        self.toast(&message);
                        if self.imp().admin_view.borrow().as_ref().is_some_and(|(id, _)| *id == device_id) {
                            self.imp().device_view.pop_to_tag("overview");
                        }
                    }
                }
            }
            Event::CardStatus { device_id, apps } => {
                if let Some((kind, dialog)) = self.card_dialog_for(&device_id) {
                    dialog.set_attempts(kind.attempts(&apps));
                }
                if let Some(dialog) = self.setting_dialog_for(&device_id, true) {
                    dialog.set_attempts(CardPinKind::OpenPgpAdmin.attempts(&apps));
                }
                self.set_apps(&device_id, apps);
            }
            Event::CardPinChanged { device_id, kind, apps } => {
                self.set_writing(false);
                if let Some((_, dialog)) = self.card_dialog_for(&device_id) {
                    dialog.close();
                }
                self.set_apps(&device_id, apps);
                self.toast(&kind.done());
            }
            Event::CardPinFailed { device_id, kind, error, apps } => {
                self.set_writing(false);
                let message = card_pins::error_message(&error);
                let attempts = match (kind.attempts(&apps), &error) {
                    // The PUK counter is only known from a failed try.
                    (Attempts::NotReported, iso7816::Error::WrongPin { retries: Some(n) }) => {
                        Attempts::Left((*n).into())
                    }
                    (_, iso7816::Error::Blocked) => Attempts::Blocked,
                    (attempts, _) => attempts,
                };
                match self.card_dialog_for(&device_id) {
                    Some((_, dialog)) => dialog.fail(&message, attempts),
                    None => self.toast(&message),
                }
                self.set_apps(&device_id, apps);
            }
            Event::AlwaysUvSet { device_id, info, retries } => {
                self.set_writing(false);
                if let Some(dialog) = self.pin_dialog_for(&device_id) {
                    dialog.close();
                }
                let on = info.always_uv() == Some(true);
                self.set_fido(&device_id, info, retries);
                self.toast(&if on {
                    gettext("The security key now always asks for the PIN")
                } else {
                    gettext("The security key no longer always asks for the PIN")
                });
            }
            Event::AlwaysUvFailed { change, error, retries } => {
                self.set_writing(false);
                let device_id = change.get().device_id.clone();
                if retries.is_some() {
                    self.set_retries(&device_id, retries);
                }
                let message = format::error(&error);
                match self.pin_dialog_for(&device_id) {
                    Some(dialog) => {
                        self.imp().pending_setting.replace(Some(PendingSetting::AlwaysUv(change)));
                        dialog.fail(&message, format::attempts(retries));
                    }
                    None => self.toast(&message),
                }
            }
            Event::SignaturePinSet { device_id, apps } => {
                self.set_writing(false);
                if let Some(dialog) = self.pin_dialog_for(&device_id) {
                    dialog.close();
                }
                let each = apps.openpgp.as_ref().is_some_and(|s| s.pin_for_each_signature);
                self.set_apps(&device_id, apps);
                self.toast(&if each {
                    gettext("The card now asks for the PIN for each signature")
                } else {
                    gettext("The card now asks for the PIN only once")
                });
            }
            Event::SignaturePinFailed { change, error, apps } => {
                self.set_writing(false);
                let device_id = change.get().device_id.clone();
                let message = card_pins::error_message(&error);
                let attempts = match error {
                    iso7816::Error::Blocked => Attempts::Blocked,
                    _ => CardPinKind::OpenPgpAdmin.attempts(&apps),
                };
                match self.pin_dialog_for(&device_id) {
                    Some(dialog) => {
                        self.imp().pending_setting.replace(Some(PendingSetting::SignaturePin(change)));
                        dialog.fail(&message, attempts);
                    }
                    None => self.toast(&message),
                }
                self.set_apps(&device_id, apps);
            }
            Event::Retries { device_id, retries } => {
                self.set_retries(&device_id, Some(retries));
                if !self.asks_admin_pin()
                    && let Some(dialog) = self.pin_dialog_for(&device_id)
                {
                    dialog.set_attempts(format::attempts(Some(retries)));
                }
                if let Some(dialog) = self.change_dialog_for(&device_id) {
                    dialog.set_attempts(format::attempts(Some(retries)));
                }
            }
            Event::PinChanged { device_id, info, retries } => {
                self.set_writing(false);
                let was_set = matches!(
                    self.imp().devices.borrow().iter().find(|d| d.device_id == device_id).map(|d| &d.state),
                    Some(DeviceState::Ready { info: Some(info), .. }) if info.pin_is_set()
                );
                if let Some(dialog) = self.change_dialog_for(&device_id) {
                    dialog.close();
                }
                self.set_fido(&device_id, info, retries);
                self.toast(&if was_set { gettext("PIN changed") } else { gettext("PIN set") });
            }
            Event::Deleted { device_id, credential } => {
                self.set_writing(false);
                if let Some(dialog) = self.pin_dialog_for(&device_id) {
                    dialog.close();
                }
                self.remove_passkey(&credential);
                self.toast(&gettext("Passkey deleted"));
            }
            Event::DeleteNeedsPin { deletion, error, retries } => {
                self.set_writing(false);
                let device_id = deletion.get().device_id.clone();
                if retries.is_some() {
                    self.set_retries(&device_id, retries);
                }
                self.imp().pending_deletion.replace(Some(deletion));
                match (self.pin_dialog_for(&device_id), error) {
                    (Some(dialog), Some(error)) => dialog.fail(&format::error(&error), format::attempts(retries)),
                    (Some(dialog), None) => dialog.set_attempts(format::attempts(retries)),
                    (None, _) => self.ask_for_pin_to_delete(&device_id, retries),
                }
            }
            Event::Unlocked { device_id, passkeys, retries } => {
                if retries.is_some() {
                    self.set_retries(&device_id, retries);
                }
                self.show_passkeys(device_id, passkeys);
            }
            Event::Failed { device_id, operation, error, retries } => {
                let message = format::error(&error);
                if retries.is_some() {
                    self.set_retries(&device_id, retries);
                }
                match operation {
                    Operation::Open => self.set_state(&device_id, DeviceState::Failed { message }),
                    Operation::ChangePin => {
                        self.set_writing(false);
                        match self.change_dialog_for(&device_id) {
                            Some(dialog) => dialog.fail(&message, self.change_attempts(&device_id, retries)),
                            None => self.toast(&message),
                        }
                    }
                    Operation::Delete => {
                        self.set_writing(false);
                        if let Some(dialog) = self.pin_dialog_for(&device_id) {
                            dialog.close();
                        }
                        self.toast(&message);
                    }
                    Operation::Retries | Operation::Unlock => {
                        if let Some(dialog) = self.change_dialog_for(&device_id) {
                            dialog.fail(&message, self.change_attempts(&device_id, retries));
                        } else if let Some(dialog) = self.pin_dialog_for(&device_id) {
                            dialog.fail(&message, format::attempts(retries));
                        } else {
                            self.toast(&message);
                        }
                    }
                }
            }
        }
    }

    /// Follows cards in PC/SC readers as they come and go.
    fn update_readers(&self, readers: Vec<Reader>) {
        let imp = self.imp();
        imp.readers_known.set(true);
        if imp.service_unavailable.replace(false) {
            imp.empty_page.set_title(&gettext("No Security Key"));
            imp.empty_page
                .set_description(Some(&gettext("Plug in your security key, insert your card into the reader, or place it on the contactless area.")));
        }

        let cards: Vec<_> = readers
            .into_iter()
            .filter_map(|reader| Some((DeviceId::Pcsc(reader.name), reader.card?)))
            .collect();

        // Forget cards that were removed, or replaced by another one.
        let gone: Vec<DeviceId> = imp
            .devices
            .borrow()
            .iter()
            .filter(|d| matches!(d.device_id, DeviceId::Pcsc(_)))
            .filter(|d| !cards.iter().any(|(id, card)| *id == d.device_id && card.atr == d.atr))
            .map(|d| d.device_id.clone())
            .collect();
        for device_id in gone {
            self.remove_device(&device_id);
        }

        for (device_id, card) in cards {
            let mut reopen = false;
            let known = imp.devices.borrow_mut().iter_mut().find(|d| d.device_id == device_id).map(|device| {
                // Read the card again once another application lets go of
                // it, if that is what stopped us. Only on that transition:
                // our own connection also produces reader events.
                if device.exclusive && !card.exclusive && matches!(device.state, DeviceState::Failed { .. }) {
                    device.state = DeviceState::Opening;
                    device.row.set_subtitle(&gettext("Reading…"));
                    reopen = true;
                }
                device.exclusive = card.exclusive;
            });
            if reopen {
                self.send(Request::Open(device_id));
            } else if known.is_none() {
                self.add_device(Device {
                    device_id,
                    title: format::device_title(card.contactless),
                    atr: card.atr,
                    exclusive: card.exclusive,
                    emulated: false,
                    bridged: false,
                    deferred: false,
                    ready_at: None,
                    row: adw::ActionRow::new(),
                    state: DeviceState::Opening,
                });
            }
        }
        self.select_first();
        self.show_selected();
        self.open_deferred();
    }

    /// Follows USB security keys as they come and go.
    fn update_hid(&self, keys: Vec<HidDevice>) {
        let imp = self.imp();
        let gone: Vec<DeviceId> = imp
            .devices
            .borrow()
            .iter()
            .filter(|d| match &d.device_id {
                DeviceId::Hid(path) => !keys.iter().any(|key| key.path == *path),
                DeviceId::Pcsc(_) => false,
            })
            .map(|d| d.device_id.clone())
            .collect();
        for device_id in gone {
            self.remove_device(&device_id);
        }
        for key in keys {
            let device_id = DeviceId::Hid(key.path);
            if imp.devices.borrow().iter().any(|d| d.device_id == device_id) {
                continue;
            }
            let title = if key.name.trim().is_empty() { gettext("USB Security Key") } else { key.name };
            self.add_device(Device {
                device_id,
                title,
                atr: Vec::new(),
                exclusive: false,
                emulated: key.emulated,
                bridged: false,
                deferred: key.emulated,
                ready_at: None,
                row: adw::ActionRow::new(),
                state: DeviceState::Opening,
            });
        }
        self.select_first();
        self.show_selected();
    }

    /// Lists a new device and starts reading it.
    fn add_device(&self, device: Device) {
        let imp = self.imp();
        let row = &device.row;
        row.set_title(&device.title);
        row.set_subtitle(&gettext("Reading…"));
        row.set_use_markup(false);
        row.set_activatable(true);
        let icon = match device.device_id {
            DeviceId::Pcsc(_) => "smartcard-symbolic",
            DeviceId::Hid(_) => "media-removable-symbolic",
        };
        row.add_prefix(&gtk::Image::from_icon_name(icon));
        imp.device_list.append(row);
        let device_id = device.device_id.clone();
        let deferred = device.deferred;
        imp.devices.borrow_mut().push(device);
        self.hide_duplicates();
        if !deferred {
            self.send(Request::Open(device_id));
        }
        self.open_deferred();
    }

    /// Reads the emulated keys that were waiting, once the readers are
    /// known and no card is being read.
    fn open_deferred(&self) {
        let imp = self.imp();
        if !imp.readers_known.get() {
            return;
        }
        let ready: Vec<DeviceId> = {
            let mut devices = imp.devices.borrow_mut();
            let card_opening = devices
                .iter()
                .any(|d| matches!(d.device_id, DeviceId::Pcsc(_)) && matches!(d.state, DeviceState::Opening));
            if card_opening {
                return;
            }
            devices
                .iter_mut()
                .filter(|d| d.deferred)
                .map(|d| {
                    d.deferred = false;
                    d.device_id.clone()
                })
                .collect()
        };
        for device_id in ready {
            self.send(Request::Open(device_id));
        }
    }

    /// On a wide window, shows the first device rather than nothing.
    fn select_first(&self) {
        let imp = self.imp();
        if imp.device_list.selected_row().is_none() && !imp.split_view.is_collapsed() {
            let first = imp.devices.borrow().iter().find(|d| d.row.is_visible()).map(|d| d.row.clone());
            if let Some(row) = first {
                imp.device_list.select_row(Some(&row));
            }
        }
    }

    fn remove_device(&self, device_id: &DeviceId) {
        let imp = self.imp();
        let Some(index) = imp.devices.borrow().iter().position(|d| d.device_id == *device_id) else {
            return;
        };
        let device = imp.devices.borrow_mut().remove(index);
        imp.device_list.remove(&device.row);
        self.hide_duplicates();
        self.open_deferred();
        self.send(Request::Close(device_id.clone()));

        if let Some(dialog) = self.pin_dialog_for(device_id) {
            dialog.close();
        }
        if let Some(dialog) = self.change_dialog_for(device_id) {
            dialog.close();
        }
        if let Some((_, dialog)) = self.card_dialog_for(device_id) {
            dialog.close();
        }
        if let Some(dialog) = self.admin_dialog_for(device_id) {
            dialog.close();
        }
        if let Some(dialog) = self.applet_dialog_for(device_id) {
            dialog.close();
        }
        if let Some(dialog) = self.key_dialog_for(device_id) {
            dialog.close();
        }
        if imp.unlocked.borrow().as_ref() == Some(device_id) {
            imp.device_view.pop_to_tag("overview");
            self.toast(&gettext("The security key was removed. Its passkeys are no longer shown."));
        }
        if imp.admin_view.borrow().as_ref().is_some_and(|(id, _)| id == device_id) {
            imp.device_view.pop_to_tag("overview");
            self.toast(&gettext("The card was removed. Its admin keys are forgotten."));
        }
        if imp.selected.borrow().as_ref() == Some(device_id) {
            imp.selected.replace(None);
        }
    }

    fn service_unavailable(&self) {
        let imp = self.imp();
        // Without pcscd there is no card to wait for.
        imp.readers_known.set(true);
        imp.service_unavailable.set(true);
        // Only cards depend on pcscd; USB keys stay.
        let cards: Vec<_> = imp
            .devices
            .borrow()
            .iter()
            .filter(|d| matches!(d.device_id, DeviceId::Pcsc(_)))
            .map(|d| d.device_id.clone())
            .collect();
        for device_id in cards {
            self.remove_device(&device_id);
        }
        imp.empty_page.set_title(&gettext("Smart Card Service Unavailable"));
        imp.empty_page.set_description(Some(&gettext(
            "Sésame cannot reach pcscd. Check that the pcscd service is installed and running.",
        )));
        self.show_selected();
        self.open_deferred();
    }

    fn select_row(&self, row: Option<&gtk::ListBoxRow>) {
        let imp = self.imp();
        let device_id = row.and_then(|row| {
            imp.devices
                .borrow()
                .iter()
                .find(|d| d.row.upcast_ref::<gtk::ListBoxRow>() == row)
                .map(|d| d.device_id.clone())
        });
        if *imp.selected.borrow() != device_id {
            imp.device_view.pop_to_tag("overview");
            imp.selected.replace(device_id.clone());
        }
        self.show_selected();
        if device_id.is_some() && imp.split_view.is_collapsed() {
            imp.split_view.set_show_content(true);
        }
    }

    fn set_state(&self, device_id: &DeviceId, state: DeviceState) {
        let imp = self.imp();
        if let Some(device) = imp.devices.borrow_mut().iter_mut().find(|d| d.device_id == *device_id) {
            device.state = state;
            if device.emulated {
                device.ready_at = matches!(device.state, DeviceState::Ready { .. }).then(Instant::now);
            }
            device.row.set_subtitle(&match &device.state {
                DeviceState::Opening => gettext("Reading…"),
                DeviceState::Ready { info: Some(info), .. } => format::versions(info),
                DeviceState::Ready { info: None, apps, .. } => {
                    let mut names = Vec::new();
                    if apps.openpgp.is_some() {
                        names.push("OpenPGP");
                    }
                    if apps.piv.is_some() {
                        names.push("PIV");
                    }
                    if names.is_empty() { gettext("No known applet") } else { names.join(" · ") }
                }
                DeviceState::Failed { message } => message.clone(),
            });
        }
        self.hide_duplicates();
        self.open_deferred();
        self.show_selected();
    }

    /// Hides a USB key that a bridge makes of a card, so that the card
    /// shows once, as itself. An emulated key shows only once it is read,
    /// no card is being read, a grace period has passed, and it was never
    /// found to match a listed card; once it was, it stays hidden, since
    /// without the card it has nothing behind it. Real USB keys are never
    /// hidden.
    fn hide_duplicates(&self) {
        const GRACE: Duration = Duration::from_secs(2);
        let imp = self.imp();
        let mut devices = imp.devices.borrow_mut();
        let card_opening = devices
            .iter()
            .any(|d| matches!(d.device_id, DeviceId::Pcsc(_)) && matches!(d.state, DeviceState::Opening));
        let mut recheck: Option<Duration> = None;
        let cards: Vec<AuthenticatorInfo> = devices
            .iter()
            .filter(|d| matches!(d.device_id, DeviceId::Pcsc(_)))
            .filter_map(|d| match &d.state {
                DeviceState::Ready { info: Some(info), .. } => Some((**info).clone()),
                _ => None,
            })
            .collect();
        let mut hid_selected = false;
        for device in devices.iter_mut().filter(|d| d.emulated) {
            if let DeviceState::Ready { info: Some(info), .. } = &device.state
                && cards.iter().any(|card| card.looks_like(info))
            {
                device.bridged = true;
            }
            let readable = matches!(device.state, DeviceState::Ready { info: Some(_), .. });
            let waiting = device.ready_at.map(|at| GRACE.saturating_sub(at.elapsed())).filter(|left| !left.is_zero());
            if let Some(left) = waiting {
                recheck = Some(recheck.map_or(left, |r| r.min(left)));
            }
            let hidden = device.bridged || !readable || card_opening || waiting.is_some();
            device.row.set_visible(!hidden);
            if hidden && imp.selected.borrow().as_ref() == Some(&device.device_id) {
                hid_selected = true;
            }
        }
        drop(devices);
        if let Some(left) = recheck {
            glib::timeout_add_local_once(
                left,
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move || {
                        window.hide_duplicates();
                        window.select_first();
                        window.show_selected();
                    }
                ),
            );
        }
        if hid_selected {
            imp.device_list.unselect_all();
            imp.selected.replace(None);
            self.select_first();
        }
    }

    /// Records what the FIDO applet reports after a PIN change.
    fn set_fido(&self, device_id: &DeviceId, new_info: Box<AuthenticatorInfo>, new_retries: Option<PinRetries>) {
        let imp = self.imp();
        if let Some(device) = imp.devices.borrow_mut().iter_mut().find(|d| d.device_id == *device_id)
            && let DeviceState::Ready { info, retries, .. } = &mut device.state
        {
            *info = Some(new_info);
            *retries = new_retries;
        }
        self.hide_duplicates();
        self.show_selected();
    }

    /// Records the OpenPGP and PIV counters as last read.
    fn set_apps(&self, device_id: &DeviceId, new: CardApps) {
        let imp = self.imp();
        if let Some(device) = imp.devices.borrow_mut().iter_mut().find(|d| d.device_id == *device_id)
            && let DeviceState::Ready { apps, .. } = &mut device.state
        {
            *apps = new;
        }
        self.show_selected();
    }

    fn apps_of(&self, device_id: &DeviceId) -> Option<CardApps> {
        match self.imp().devices.borrow().iter().find(|d| d.device_id == *device_id) {
            Some(Device { state: DeviceState::Ready { apps, .. }, .. }) => Some(apps.clone()),
            _ => None,
        }
    }

    fn set_retries(&self, device_id: &DeviceId, new: Option<PinRetries>) {
        let imp = self.imp();
        if let Some(device) = imp.devices.borrow_mut().iter_mut().find(|d| d.device_id == *device_id)
            && let DeviceState::Ready { retries, .. } = &mut device.state
        {
            *retries = new;
        }
        self.show_selected();
    }

    /// Shows the selected card on the overview page.
    fn show_selected(&self) {
        let imp = self.imp();
        let devices = imp.devices.borrow();
        let selected = imp.selected.borrow();
        let device = selected.as_ref().and_then(|r| devices.iter().find(|d| d.device_id == *r));
        let Some(device) = device else {
            imp.overview_page.set_title(&gettext("Security Key"));
            imp.overview_stack.set_visible_child_name("empty");
            return;
        };
        imp.overview_page.set_title(&device.title);
        match &device.state {
            DeviceState::Opening => imp.overview_stack.set_visible_child_name("loading"),
            DeviceState::Failed { message } => {
                imp.message_page.set_title(&gettext("Cannot Read This Card"));
                imp.message_page
                    .set_description(Some(&glib::markup_escape_text(message)));
                imp.overview_stack.set_visible_child_name("message");
            }
            DeviceState::Ready { info, retries, apps, admin } => {
                self.show_info(device, info.as_deref(), *retries);
                self.show_card_apps(apps);
                self.show_admin(info.is_none() && apps.is_empty(), admin.as_deref());
                imp.overview_stack.set_visible_child_name("device");
            }
        }
    }

    fn show_info(&self, device: &Device, info: Option<&AuthenticatorInfo>, retries: Option<PinRetries>) {
        let imp = self.imp();
        let set = |row: &adw::ActionRow, value: Option<String>| {
            row.set_visible(value.as_ref().is_some_and(|v| !v.is_empty()));
            row.set_subtitle(value.as_deref().unwrap_or_default());
        };
        set(&imp.reader_row, Some(format::connection(&device.device_id)));
        let Some(info) = info else {
            imp.fido_group.set_visible(false);
            for row in [
                &imp.versions_row,
                &imp.storage_row,
                &imp.algorithms_row,
                &imp.extensions_row,
                &imp.aaguid_row,
                &imp.firmware_row,
            ] {
                row.set_visible(false);
            }
            return;
        };
        imp.fido_group.set_visible(info.supports_pin() || info.supports_credential_management());
        imp.pin_row.set_visible(info.supports_pin());
        imp.pin_row.set_subtitle(&format::pin_state(info, retries));
        // A first PIN can always be set; changing needs a usable PIN.
        let can_edit = !info.pin_is_set() || format::pin_usable(info, retries);
        imp.pin_row.set_activatable(can_edit);
        imp.pin_row_arrow.set_visible(can_edit);

        imp.passkeys_row.set_visible(info.supports_credential_management());
        imp.always_uv_row.set_visible(info.always_uv().is_some());
        self.sync_switch(&imp.always_uv_row, info.always_uv() == Some(true));
        imp.always_uv_row
            .set_sensitive(info.can_toggle_always_uv() && format::pin_usable(info, retries));
        let usable = format::pin_usable(info, retries);
        imp.passkeys_row.set_sensitive(usable);
        imp.passkeys_row.set_subtitle(&if !info.pin_is_set() {
            gettext("A PIN is needed to see them")
        } else if usable {
            gettext("Unlock with the PIN to see them")
        } else {
            gettext("Unavailable until the PIN can be used again")
        });

        set(&imp.versions_row, Some(format::versions(info)));
        set(&imp.storage_row, info.remaining_discoverable_credentials.map(format::room));
        set(&imp.algorithms_row, Some(format::algorithms(info)));
        set(&imp.extensions_row, Some(info.extensions.join(", ")));
        set(&imp.aaguid_row, Some(format::aaguid(info)));
        set(&imp.firmware_row, info.firmware_version.map(|v| v.to_string()));
    }

    /// Shows the OpenPGP and PIV secrets and their counters.
    fn show_card_apps(&self, apps: &CardApps) {
        let imp = self.imp();
        let show = |row: &adw::ActionRow, kind: CardPinKind, usable: bool| {
            let attempts = kind.attempts(apps);
            if !matches!(kind, CardPinKind::OpenPgpUnblock | CardPinKind::PivUnblock) {
                row.set_subtitle(&format::counter(attempts));
            }
            row.set_sensitive(usable && !matches!(attempts, Attempts::Blocked | Attempts::Reading));
        };

        imp.openpgp_group.set_visible(apps.openpgp.is_some());
        if let Some(status) = &apps.openpgp {
            // Group descriptions are parsed as markup.
            let mut description = gettext("Version {version} · serial {serial}")
                .replace("{version}", &format!("{}.{}", status.version.0, status.version.1))
                .replace("{serial}", &status.serial_number());
            if status.kdf {
                description = format!(
                    "{description}\n{}",
                    gettext("This card turns PINs into keys before checking them, which Sésame does not support yet.")
                );
            }
            imp.openpgp_group.set_description(Some(&glib::markup_escape_text(&description)));
            for (row, kind) in [
                (&imp.openpgp_user_row, CardPinKind::OpenPgpUser),
                (&imp.openpgp_admin_row, CardPinKind::OpenPgpAdmin),
                (&imp.openpgp_unblock_row, CardPinKind::OpenPgpUnblock),
            ] {
                show(row, kind, !status.kdf);
            }
            self.sync_switch(&imp.openpgp_signature_row, status.pin_for_each_signature);
            imp.openpgp_signature_row.set_sensitive(!status.kdf && status.admin.tries > 0);
        }

        imp.piv_group.set_visible(apps.piv.is_some());
        if apps.piv.is_some() {
            for (row, kind) in [
                (&imp.piv_pin_row, CardPinKind::PivPin),
                (&imp.piv_puk_row, CardPinKind::PivPuk),
                (&imp.piv_unblock_row, CardPinKind::PivUnblock),
            ] {
                show(row, kind, true);
            }
        }
    }

    /// Shows what the security domain lets anyone read, on the overview.
    fn show_admin(&self, blank: bool, admin: Option<&CardInfo>) {
        let imp = self.imp();
        imp.admin_group.set_visible(admin.is_some());
        imp.blank_row.set_visible(blank && admin.is_some());
        let rows = [&imp.chip_row, &imp.java_card_row, &imp.administration_row];
        let Some(info) = admin else {
            rows.iter().for_each(|row| row.set_visible(false));
            return;
        };
        imp.content_row.set_subtitle(&match info.resources.given().and_then(|r| r.free_persistent) {
            Some(free) => gettext("{} free. The card shows its content only with its admin keys")
                .replace("{}", &applets::kilobytes(free)),
            None => gettext("The card shows them only with its admin keys"),
        });

        let chip = info.cplc.given().map(|cplc| {
            let maker = cplc.fabricator_name().map_or_else(|| format!("{:04X}", cplc.ic_fabricator), str::to_owned);
            gettext("{maker}, type {type}").replace("{maker}", &maker).replace("{type}", &format!("{:04X}", cplc.ic_type))
        });
        imp.chip_row.set_visible(chip.is_some());
        imp.chip_row.set_subtitle(chip.as_deref().unwrap_or_default());

        imp.java_card_row.set_visible(true);
        imp.java_card_row.set_subtitle(&match &info.recognition {
            Reported::Given(recognition) => match recognition.java_card {
                Some(version) => gettext("Version {}").replace("{}", &version.to_string()),
                None => gettext("Not given by the card"),
            },
            Reported::Refused => gettext("Known after unlocking"),
            Reported::NotGiven => gettext("Not given by the card"),
        });

        imp.administration_row.set_visible(true);
        let protocols = info.recognition.given().map(|r| {
            r.protocols.iter().map(|p| format!("SCP{:02X}", p.scp)).collect::<Vec<_>>().join(", ")
        });
        imp.administration_row.set_subtitle(&if info.locked {
            gettext("Locked: only its security domain answers")
        } else {
            match protocols.filter(|p| !p.is_empty()) {
                Some(protocols) => protocols,
                None => gettext("Protocol and state known after unlocking"),
            }
        });
    }

    fn admin_dialog_for(&self, device_id: &DeviceId) -> Option<Rc<AdminKeysDialog>> {
        match &*self.imp().admin_dialog.borrow() {
            Some((r, dialog)) if r == device_id => Some(dialog.clone()),
            _ => None,
        }
    }

    /// Opens the dialog that asks for the admin keys of the selected card.
    fn ask_for_admin_keys(&self) {
        let imp = self.imp();
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let dialog = AdminKeysDialog::new(
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                #[upgrade_or]
                Ok(()),
                move |[enc, mac, dek]| {
                    let keys = StaticKeys::from_hex(&enc, &mac, &dek).map_err(applets::key_message)?;
                    window.imp().admin_key_length.set(keys.len());
                    window.send(Request::AdminUnlock { device_id: device_id.clone(), keys });
                    Ok(())
                }
            ),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                move || window.confirm_test_keys(&device_id)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                window.imp().admin_dialog.take();
            }
        ));
        imp.admin_dialog.replace(Some((device_id, dialog.clone())));
        dialog.present(self);
    }

    /// Asks whether to try the public factory keys, and tries them once if
    /// so.
    fn confirm_test_keys(&self, device_id: &DeviceId) {
        let question = Question {
            heading: gettext("Try the Public Factory Keys?"),
            body: gettext(
                "Many cards leave the factory with publicly known test keys, 40 41 42 … 4F. \
                 If this card has other keys, the attempt may count against its limit.",
            ),
            action: gettext("_Try Them"),
            destructive: false,
        };
        confirm::ask(
            self,
            question,
            TestKeyTrial { device_id: device_id.clone() },
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |trial: Confirmed<TestKeyTrial>| {
                    window.imp().admin_key_length.set(globalplatform::keys::TEST_KEY.len());
                    if let Some(dialog) = window.admin_dialog_for(&trial.get().device_id) {
                        dialog.set_busy();
                    }
                    window.send(Request::AdminUnlockTestKeys(trial));
                }
            ),
        );
    }

    /// Hides the content of the card and makes the worker forget its keys.
    fn forget_admin(&self) {
        let imp = self.imp();
        self.clear_admin_rows();
        if let Some((device_id, _)) = imp.admin_view.take() {
            self.send(Request::AdminForget(device_id.clone()));
            if imp.card_changed.take() {
                self.reopen(&device_id);
            }
        }
    }

    /// Reads a card again, as when it is inserted.
    fn reopen(&self, device_id: &DeviceId) {
        let known = self.imp().devices.borrow_mut().iter_mut().find(|d| d.device_id == *device_id).map(|device| {
            device.state = DeviceState::Opening;
            device.row.set_subtitle(&gettext("Reading…"));
        });
        if known.is_some() {
            self.send(Request::Open(device_id.clone()));
            self.show_selected();
        }
    }

    fn applet_dialog_for(&self, device_id: &DeviceId) -> Option<Rc<AppletFileDialog>> {
        match &*self.imp().applet_dialog.borrow() {
            Some((id, dialog)) if id == device_id => Some(dialog.clone()),
            _ => None,
        }
    }

    /// Asks to confirm the installation of `cap`, then sends it.
    fn confirm_install(&self, device_id: &DeviceId, entry: &'static catalogue::Entry, cap: &CapFile) {
        let instance = match catalogue::instance_aid(entry, cap) {
            Ok(instance) => instance,
            Err(error) => return self.toast(&applets::error_message(&error)),
        };
        let body = match entry.installed_size {
            Some(size) => gettext(
                "It takes about {size} of the card's memory. Keep the card in the reader until it is done. If the \
                 card refuses it, Sésame removes what it loaded.",
            )
            .replace("{size}", &applets::kilobytes(size)),
            None => gettext(
                "It takes at least {size} of the card's memory. Keep the card in the reader until it is done. If \
                 the card refuses it, Sésame removes what it loaded.",
            )
            .replace("{size}", &applets::kilobytes(cap.load_file().len() as u32)),
        };
        let question = Question {
            heading: gettext("Install {}?").replace("{}", entry.name),
            body,
            action: gettext("_Install"),
            destructive: false,
        };
        let install = AppletInstall { device_id: device_id.clone(), entry, cap: cap.clone(), instance };
        confirm::ask(
            self,
            question,
            install,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |install: Confirmed<AppletInstall>| {
                    let Some(dialog) = window.applet_dialog_for(&install.get().device_id) else { return };
                    dialog.set_busy();
                    window.set_writing(true);
                    window.send(Request::InstallApplet(install));
                }
            ),
        );
    }

    fn key_dialog_for(&self, device_id: &DeviceId) -> Option<Rc<KeyChangeDialog>> {
        match &*self.imp().key_dialog.borrow() {
            Some((id, dialog)) if id == device_id => Some(dialog.clone()),
            _ => None,
        }
    }

    /// Makes new random admin keys and shows them, to replace the current
    /// ones once the user saved them.
    fn ask_for_new_keys(&self) {
        let imp = self.imp();
        let (device_id, des, current_version) = {
            let view = imp.admin_view.borrow();
            let Some((device_id, view)) = view.as_ref() else { return };
            (device_id.clone(), matches!(view.protocol, Protocol::Scp02 { .. }), view.key_version)
        };
        let keys = match StaticKeys::random(imp.admin_key_length.get(), des) {
            Ok(keys) => keys,
            Err(error) => return self.toast(&applets::error_message(&error)),
        };
        let hex = keys.to_hex();
        drop(keys);
        let replaces_initial = current_version == 0xff;
        let check_dek = {
            let hex = hex.clone();
            move |text: &str| StaticKeys::from_hex(&hex[0], &hex[1], &hex[2]).is_ok_and(|keys| keys.dek_matches(text))
        };
        let shown = hex.clone();
        let dialog = KeyChangeDialog::new(
            &shown,
            replaces_initial,
            check_dek,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                move || window.confirm_key_change(&device_id, &hex, replaces_initial)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                let imp = window.imp();
                imp.key_dialog.take();
                if imp.keys_unverified.take() {
                    imp.device_view.pop_to_tag("overview");
                }
            }
        ));
        imp.key_dialog.replace(Some((device_id, dialog.clone())));
        dialog.present(self);
    }

    /// Asks to confirm the key change, saying what losing the keys means,
    /// then sends it.
    fn confirm_key_change(&self, device_id: &DeviceId, hex: &[Zeroizing<String>; 3], replaces_initial: bool) {
        let Ok(keys) = StaticKeys::from_hex(&hex[0], &hex[1], &hex[2]) else { return };
        let body = if replaces_initial {
            gettext(
                "The factory keys stop working. Without the new keys, no applet can ever be installed or removed on \
                 this card again, and nobody can recover them.",
            )
        } else {
            gettext(
                "The current keys stop working. Without the new keys, no applet can ever be installed or removed on \
                 this card again, and nobody can recover them.",
            )
        };
        let question = Question {
            heading: gettext("Change the Admin Keys?"),
            body,
            action: gettext("_Change Keys"),
            destructive: true,
        };
        confirm::ask(
            self,
            question,
            KeyChange { device_id: device_id.clone(), keys },
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |change: Confirmed<KeyChange>| {
                    let Some(dialog) = window.key_dialog_for(&change.get().device_id) else { return };
                    dialog.set_busy();
                    window.set_writing(true);
                    window.send(Request::ChangeAdminKeys(change));
                }
            ),
        );
    }

    /// A button that opens the release page of a recognized applet in the
    /// browser, through the portal: Sésame itself has no network access.
    fn release_button(&self, entry: &'static catalogue::Entry) -> gtk::Button {
        let button = gtk::Button::builder()
            .label(gettext("_Get"))
            .use_underline(true)
            .valign(gtk::Align::Center)
            .tooltip_text(gettext("Open the release page of {}").replace("{}", entry.name))
            .build();
        let failed = gettext("The release page could not be opened.");
        button.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                let failed = failed.clone();
                gtk::UriLauncher::new(entry.release_page).launch(
                    Some(&window),
                    gio::Cancellable::NONE,
                    glib::clone!(
                        #[weak]
                        window,
                        move |result| {
                            if let Err(error) = result {
                                log::debug!("opening a release page failed: {error}");
                                window.toast(&failed);
                            }
                        }
                    ),
                );
            }
        ));
        button
    }

    /// A button that asks to remove an applet or a package.
    fn remove_button(&self, removal: AppletRemoval, kind: applets::RemovalKind) -> gtk::Button {
        // Sésame can put back only a whole package it recognizes.
        let whole_package = removal.related || matches!(kind, applets::RemovalKind::Package);
        let reinstallable = whole_package && catalogue::installs_package(&removal.aid);
        let button = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text(gettext("Remove {}").replace("{}", &removal.name))
            .css_classes(["flat"])
            .build();
        button.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.confirm_removal(removal.clone(), kind, reinstallable)
        ));
        button
    }

    /// Asks to confirm a removal, saying what it erases, then sends it.
    fn confirm_removal(&self, removal: AppletRemoval, kind: applets::RemovalKind, reinstallable: bool) {
        let question = Question {
            heading: gettext("Remove {}?").replace("{}", &removal.name),
            body: applets::removal_consequence(kind, reinstallable),
            action: gettext("_Remove"),
            destructive: true,
        };
        let on_confirm = glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |removal: Confirmed<AppletRemoval>| {
                window.set_writing(true);
                window.send(Request::RemoveApplet(removal));
            }
        );
        match applets::removal_acknowledgement(kind, reinstallable) {
            Some(acknowledgement) => confirm::ask_acknowledged(self, question, acknowledgement, removal, on_confirm),
            None => confirm::ask(self, question, removal, on_confirm),
        }
    }

    /// Says what to change right after an installation.
    fn invite_to_change_factory_state(&self, entry: &catalogue::Entry) {
        let body = match entry.factory {
            Factory::NoPin => gettext(
                "It has no PIN yet: until one is set, anyone holding the card can use it. Set a PIN from the card's \
                 page.",
            ),
            Factory::Pins { user, admin } => gettext(
                "Its PINs are the public factory ones: {user} for the user PIN and {admin} for the admin PIN. Change \
                 both from the card's page before using it.",
            )
            .replace("{user}", user)
            .replace("{admin}", admin),
        };
        let dialog = adw::AlertDialog::builder()
            .heading(gettext("{} Installed").replace("{}", entry.name))
            .body(body)
            .build();
        dialog.add_responses(&[("later", &gettext("_Later")), ("card", &gettext("_Go to the Card"))]);
        dialog.set_response_appearance("card", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("card"));
        dialog.set_close_response("later");
        dialog.connect_response(
            Some("card"),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| {
                    window.imp().device_view.pop_to_tag("overview");
                }
            ),
        );
        dialog.present(Some(self));
    }

    fn clear_admin_rows(&self) {
        for (group, widget) in self.imp().admin_rows.take() {
            group.remove(&widget);
        }
    }

    fn add_admin_row(&self, group: &adw::PreferencesGroup, widget: &impl IsA<gtk::Widget>) {
        group.add(widget);
        self.imp().admin_rows.borrow_mut().push((group.clone(), widget.clone().upcast()));
    }

    /// The bar and its labels, made once.
    fn space_widgets(&self) -> (&SpaceBar, &(gtk::Label, gtk::Label, gtk::Label)) {
        let imp = self.imp();
        let label = |classes: &[&str]| {
            gtk::Label::builder()
                .xalign(0.0)
                .wrap(true)
                .css_classes(classes.to_vec())
                .build()
        };
        let labels = imp.space_text.get_or_init(|| {
            let headline = label(&["title-2", "numeric"]);
            let legend = label(&["numeric"]);
            legend.set_use_markup(true);
            let note = label(&["dim-label", "caption"]);
            (headline, legend, note)
        });
        let bar = imp.space_bar.get_or_init(|| {
            let bar = SpaceBar::new();
            imp.space_box.append(&labels.0);
            imp.space_box.append(bar.widget());
            imp.space_box.append(&labels.1);
            imp.space_box.append(&labels.2);
            bar
        });
        (bar, labels)
    }

    /// Asks for an applet file through the file chooser portal, then shows
    /// whether it fits the card.
    fn choose_applet_file(&self) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some(&gettext("Java Card Applets")));
        filter.add_suffix("cap");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let dialog = gtk::FileDialog::builder()
            .title(gettext("Open an Applet File"))
            .modal(true)
            .filters(&filters)
            .default_filter(&filter)
            .build();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                // Dismissing the chooser is not an error worth showing.
                let Ok(file) = dialog.open_future(Some(&window)).await else { return };
                match read_applet_file(&file).await {
                    Ok(cap) => window.show_applet_file(&cap),
                    Err(message) => window.toast(&message),
                }
            }
        ));
    }

    /// Shows an applet file against the card whose content is shown.
    fn show_applet_file(&self, cap: &CapFile) {
        let view_guard = self.imp().admin_view.borrow();
        // The page was left while the file was read.
        let Some((view_id, view)) = view_guard.as_ref() else { return };
        let Some(entry) = catalogue::find(cap) else {
            let (major, minor) = cap.package.version;
            let names: Vec<&str> = catalogue::projects().map(|entry| entry.name).collect();
            let dialog = adw::AlertDialog::builder()
                .heading(gettext("Unknown Applet"))
                .body(
                    gettext(
                        "Sésame installs only the builds of applets it recognizes, so that it can say what they do \
                         and what removing them erases: {names}. This file, package {aid} version {version}, is not \
                         one of them.",
                    )
                    .replace("{names}", &names.join(", "))
                    .replace("{aid}", &applets::hex(&cap.package.aid))
                    .replace("{version}", &format!("{major}.{minor}")),
                )
                .build();
            dialog.add_response("close", &gettext("_Close"));
            dialog.present(Some(self));
            return;
        };
        let findings = compat::check(cap, view, entry.installed_size);
        let device_id = view_id.clone();
        drop(view_guard);
        let dialog = AppletFileDialog::new(
            entry,
            cap,
            &findings,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                #[strong]
                cap,
                move || window.confirm_install(&device_id, entry, &cap)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                window.imp().applet_dialog.take();
            }
        ));
        self.imp().applet_dialog.replace(Some((device_id, dialog.clone())));
        dialog.present(self);
    }

    /// Shows what the card holds, as read through a secure channel.
    fn show_admin_view(&self, device_id: DeviceId, view: Box<AdminView>) {
        let imp = self.imp();
        self.clear_admin_rows();
        let registry = &view.registry;
        let applets = applets::applets(registry);

        // Space.
        let (bar, (headline, legend, note)) = self.space_widgets();
        let free = view.resources.given().and_then(|r| r.free_persistent);
        match free {
            Some(free) => {
                let mut segments = Vec::new();
                let mut parts = Vec::new();
                for applet in &applets {
                    if let Some(size) = applets::applet_size(applet) {
                        let name = applets::Known::from_instance(&applet.aid)
                            .map_or_else(|| applets::hex(&applet.aid), |k| k.name().to_owned());
                        let colour = SpaceBar::colour(segments.len());
                        parts.push(format!(
                            "<span foreground=\"{colour}\">●</span> {} ≈ {}",
                            glib::markup_escape_text(&name),
                            applets::kilobytes(size)
                        ));
                        segments.push(Segment { bytes: size, free: false });
                    }
                }
                segments.push(Segment { bytes: free, free: true });
                parts.push(gettext("○ Free {}").replace("{}", &applets::kilobytes(free)));
                headline.set_label(&gettext("{} free").replace("{}", &applets::kilobytes(free)));
                legend.set_markup(&parts.join("    "));
                note.set_label(&if segments.len() > 1 {
                    gettext(
                        "The free space is read from the card. Sizes marked ≈ are estimates: the card gives \
                         neither them nor its total capacity.",
                    )
                } else {
                    gettext("The free space is read from the card, which does not give its total capacity.")
                });
                bar.set(segments, &headline.label());
                bar.widget().set_visible(true);
                legend.set_visible(true);
            }
            None => {
                headline.set_label(&gettext("Free Space Not Reported"));
                legend.set_visible(false);
                bar.widget().set_visible(false);
                note.set_label(&gettext("This card does not say how much memory is free, nor its total capacity."));
            }
        }
        let free_ram = view.resources.given().and_then(|r| r.free_transient);
        imp.ram_row.set_visible(free_ram.is_some());
        imp.ram_label.set_label(&free_ram.map(applets::kilobytes).unwrap_or_default());

        // Applets.
        if applets.is_empty() {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(gettext("No Applets"))
                .subtitle(gettext("Nothing is installed on this card yet"))
                .build();
            self.add_admin_row(&imp.installed_group, &row);
        }
        for applet in &applets {
            let known = applets::Known::from_instance(&applet.aid);
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(known.map_or_else(|| applets::hex(&applet.aid), |k| k.name().to_owned()))
                .build();
            let mut details = Vec::new();
            if let Some(known) = known {
                details.push(known.purpose());
            }
            if applet.locked() {
                details.push(gettext("Locked"));
            }
            if known.is_none() {
                details.push(gettext("Unknown applet"));
            }
            row.set_subtitle(&details.join(" · "));
            if let Some(size) = applets::applet_size(applet) {
                let label = gtk::Label::builder()
                    .label(format!("≈ {}", applets::kilobytes(size)))
                    .css_classes(["dim-label", "numeric"])
                    .build();
                row.add_suffix(&label);
            }
            // The whole package goes when this is its only instance, so
            // that its memory comes back.
            let package = applet.load_file.as_ref().filter(|package| {
                !compat::is_platform_package(package)
                    && registry.applications.iter().filter(|a| a.load_file.as_ref() == Some(*package)).count() == 1
            });
            let name = row.title().to_string();
            let removal = match package {
                Some(package) => AppletRemoval { device_id: device_id.clone(), name, aid: package.clone(), related: true },
                None => AppletRemoval { device_id: device_id.clone(), name, aid: applet.aid.clone(), related: false },
            };
            row.add_suffix(&self.remove_button(removal, known.map(applets::RemovalKind::Applet).unwrap_or(applets::RemovalKind::Unknown)));
            self.add_admin_row(&imp.installed_group, &row);
        }

        // The applets Sésame recognizes, with where to get them.
        for entry in catalogue::projects() {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(entry.name)
                .subtitle(
                    gettext("{purpose} · version {version} · {files}")
                        .replace("{purpose}", &entry.known.purpose())
                        .replace("{version}", entry.version)
                        .replace("{files}", entry.files),
                )
                .subtitle_lines(3)
                .build();
            if registry.load_files.iter().any(|file| file.aid == entry.package) {
                let label = gtk::Label::builder().label(gettext("On This Card")).css_classes(["dim-label"]).build();
                row.add_suffix(&label);
            } else {
                row.add_suffix(&self.release_button(entry));
            }
            self.add_admin_row(&imp.available_group, &row);
        }

        // Packages.
        let platform = applets::platform_packages(registry);
        if !platform.is_empty() {
            let expander = adw::ExpanderRow::builder()
                .use_markup(false)
                .title(gettext("System Packages"))
                .subtitle(format::plural(
                    "{} package that comes with the card, not changeable here",
                    "{} packages that come with the card, not changeable here",
                    platform.len() as u64,
                ))
                .build();
            for package in platform {
                expander.add_row(&package_row(package));
            }
            self.add_admin_row(&imp.packages_group, &expander);
        }
        let others = applets::other_packages(registry);
        if !others.is_empty() {
            let expander = adw::ExpanderRow::builder()
                .use_markup(false)
                .title(gettext("Other Packages"))
                .subtitle(format::plural(
                    "{} package without an applet of its own",
                    "{} packages without an applet of their own",
                    others.len() as u64,
                ))
                .build();
            for package in others {
                let row = package_row(package);
                let removal = AppletRemoval {
                    device_id: device_id.clone(),
                    name: applets::hex(&package.aid),
                    aid: package.aid.clone(),
                    related: false,
                };
                row.add_suffix(&self.remove_button(removal, applets::RemovalKind::Package));
                expander.add_row(&row);
            }
            self.add_admin_row(&imp.packages_group, &expander);
        }

        // Keys and card.
        let mut algorithm = applets::protocol(view.protocol);
        if let Some(key) = view.keys.given().and_then(|keys| keys.iter().find(|k| k.version == view.key_version))
            && let Some(component) = key.components.first()
            && component.kind == KeyKind::Aes
        {
            algorithm = format!("{algorithm}-{}", u32::from(component.length) * 8);
        }
        imp.keyset_row.set_subtitle(
            &gettext("Set {version} · {protocol}")
                .replace("{version}", &format!("{:02X}", view.key_version))
                .replace("{protocol}", &algorithm),
        );
        let java_card = adw::ActionRow::builder()
            .use_markup(false)
            .title(gettext("Java Card"))
            .subtitle(applets::java_card(registry).unwrap_or_else(|| gettext("Not listed by the card")))
            .css_classes(["property"])
            .build();
        self.add_admin_row(&imp.keys_group, &java_card);
        if let Some(state) = registry.card_life_cycle.and_then(applets::life_cycle) {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(gettext("Card State"))
                .subtitle(state)
                .css_classes(["property"])
                .build();
            self.add_admin_row(&imp.keys_group, &row);
        }

        imp.admin_view.replace(Some((device_id, view)));
        if imp.device_view.visible_page().as_ref() != Some(&*imp.applets_nav_page) {
            imp.device_view.push_by_tag("applets");
        }
    }

    fn pin_dialog_for(&self, device_id: &DeviceId) -> Option<Rc<PinDialog>> {
        match &*self.imp().pin_dialog.borrow() {
            Some((r, dialog)) if r == device_id => Some(dialog.clone()),
            _ => None,
        }
    }

    /// Opens the PIN dialog for the selected card. The attempts left are
    /// read again first, so the count shown is current.
    fn ask_for_pin(&self) {
        let imp = self.imp();
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let dialog = PinDialog::new(Purpose::Unlock, glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[strong]
            device_id,
            #[upgrade_or]
            Ok(()),
            move |text| {
                let pin = pin_dialog::fido_pin(&text)?;
                window.send(Request::Unlock { device_id: device_id.clone(), pin });
                Ok(())
            }
        ));
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                window.imp().pin_dialog.take();
            }
        ));
        imp.pin_dialog.replace(Some((device_id.clone(), dialog.clone())));
        dialog.present(self);
        self.send(Request::Retries(device_id));
    }

    fn show_passkeys(&self, device_id: DeviceId, passkeys: Passkeys) {
        let imp = self.imp();
        // The dialog was cancelled while the card was busy: drop the token.
        let Some(dialog) = self.pin_dialog_for(&device_id) else {
            self.send(Request::Lock(device_id));
            return;
        };
        dialog.close();

        self.clear_passkeys();
        imp.room.set(passkeys.metadata.map(|m| m.remaining));

        let mut groups = Vec::new();
        let mut rows = Vec::new();
        for (party, credentials) in passkeys.sites {
            let site = party
                .id
                .clone()
                .or_else(|| party.name.clone())
                .unwrap_or_else(|| gettext("Unknown Site"));
            // Group titles and descriptions are parsed as markup.
            let group = adw::PreferencesGroup::builder()
                .title(glib::markup_escape_text(&site))
                .build();
            if let Some(name) = party.name.filter(|name| Some(name) != party.id.as_ref()) {
                group.set_description(Some(&glib::markup_escape_text(&name)));
            }
            for credential in credentials {
                let user = credential.user;
                let display = user.display_name.filter(|n| !n.is_empty());
                let name = user.name.filter(|n| !n.is_empty());
                let account = display
                    .clone()
                    .or_else(|| name.clone())
                    .unwrap_or_else(|| gettext("Unnamed Account"));
                let row = adw::ActionRow::builder().use_markup(false).title(&account).build();
                if display.is_some()
                    && let Some(name) = name.filter(|n| Some(n) != display.as_ref())
                {
                    row.set_subtitle(&name);
                }
                row.add_prefix(&gtk::Image::from_icon_name("avatar-default-symbolic"));

                let delete = gtk::Button::builder()
                    .icon_name("user-trash-symbolic")
                    .tooltip_text(gettext("Delete Passkey"))
                    .valign(gtk::Align::Center)
                    .css_classes(["flat"])
                    .build();
                delete.update_property(&[gtk::accessible::Property::Label(
                    &gettext("Delete the passkey of {account} for {site}")
                        .replace("{account}", &account)
                        .replace("{site}", &site),
                )]);
                let id = credential.id;
                delete.connect_clicked(glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    #[strong]
                    device_id,
                    #[strong]
                    id,
                    #[strong]
                    site,
                    #[strong]
                    account,
                    move |_| window.confirm_deletion(&device_id, &id, &site, &account)
                ));
                row.add_suffix(&delete);
                group.add(&row);
                rows.push(PasskeyRow { credential: id, row, group: group.clone() });
            }
            imp.passkeys_page.add(&group);
            groups.push(group);
        }
        imp.passkey_groups.replace(groups);
        imp.passkey_rows.replace(rows);
        self.update_passkeys_summary();
        imp.unlocked.replace(Some(device_id));
        if imp.device_view.visible_page().as_ref() != Some(&*imp.passkeys_nav_page) {
            imp.device_view.push_by_tag("passkeys");
        }
    }

    fn update_passkeys_summary(&self) {
        let imp = self.imp();
        let total = imp.passkey_rows.borrow().len();
        let mut summary = format::plural("{} passkey", "{} passkeys", total as u64);
        if let Some(room) = imp.room.get() {
            summary = format!("{summary} · {}", format::room(room).to_lowercase());
        }
        imp.passkeys_page.set_description(&summary);
        imp.passkeys_stack
            .set_visible_child_name(if total == 0 { "empty" } else { "list" });
    }

    fn clear_passkeys(&self) {
        let imp = self.imp();
        imp.passkey_rows.take();
        for group in imp.passkey_groups.take() {
            imp.passkeys_page.remove(&group);
        }
    }

    /// Hides the passkeys and drops the PIN token.
    fn lock(&self) {
        let imp = self.imp();
        self.clear_passkeys();
        imp.pending_deletion.take();
        if let Some(device_id) = imp.unlocked.take() {
            self.send(Request::Lock(device_id));
        }
    }

    /// Asks whether to delete a passkey, and sends the deletion if so.
    fn confirm_deletion(&self, device_id: &DeviceId, credential: &CredentialId, site: &str, account: &str) {
        let question = Question {
            heading: gettext("Delete Passkey?"),
            body: gettext(
                "The passkey of “{account}” for {site} will be erased from the security key. \
                 You will no longer be able to sign in to {site} with it.",
            )
            .replace("{account}", account)
            .replace("{site}", site),
            action: gettext("_Delete"),
            destructive: true,
        };
        let deletion = Deletion { device_id: device_id.clone(), credential: credential.clone() };
        confirm::ask(
            self,
            question,
            deletion,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |deletion| {
                    window.set_writing(true);
                    window.send(Request::Delete { deletion, pin: None });
                }
            ),
        );
    }

    /// Asks for the PIN to finish an approved deletion.
    fn ask_for_pin_to_delete(&self, device_id: &DeviceId, retries: Option<PinRetries>) {
        let imp = self.imp();
        let dialog = PinDialog::new(
            Purpose::Delete,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                Ok(()),
                move |text| {
                    let pin = pin_dialog::fido_pin(&text)?;
                    let Some(deletion) = window.imp().pending_deletion.take() else { return Ok(()) };
                    window.set_writing(true);
                    window.send(Request::Delete { deletion, pin: Some(pin) });
                    Ok(())
                }
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                let imp = window.imp();
                imp.pin_dialog.take();
                // Closing the dialog abandons the deletion.
                imp.pending_deletion.take();
            }
        ));
        dialog.set_attempts(format::attempts(retries));
        imp.pin_dialog.replace(Some((device_id.clone(), dialog.clone())));
        dialog.present(self);
    }

    fn remove_passkey(&self, credential: &CredentialId) {
        let imp = self.imp();
        let removed = {
            let mut rows = imp.passkey_rows.borrow_mut();
            rows.iter()
                .position(|r| r.credential == *credential)
                .map(|index| rows.remove(index))
        };
        let Some(removed) = removed else { return };
        removed.group.remove(&removed.row);
        let group_empty = !imp.passkey_rows.borrow().iter().any(|r| r.group == removed.group);
        if group_empty {
            imp.passkeys_page.remove(&removed.group);
            imp.passkey_groups.borrow_mut().retain(|g| *g != removed.group);
        }
        self.update_passkeys_summary();
    }

    fn change_dialog_for(&self, device_id: &DeviceId) -> Option<Rc<ChangePinDialog>> {
        match &*self.imp().change_dialog.borrow() {
            Some((r, dialog)) if r == device_id => Some(dialog.clone()),
            _ => None,
        }
    }

    /// Opens the dialog that sets or changes the PIN of the selected card.
    fn ask_for_new_pin(&self) {
        let imp = self.imp();
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let (changing, min_length) = match imp.devices.borrow().iter().find(|d| d.device_id == device_id) {
            Some(Device { state: DeviceState::Ready { info: Some(info), .. }, .. }) => {
                (info.pin_is_set(), info.min_pin_length())
            }
            _ => return,
        };
        let dialog = ChangePinDialog::new(
            format::fido_pin_dialog(changing, min_length),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                #[upgrade_or]
                Ok(()),
                move |current, new| window.submit_new_pin(&device_id, min_length, current, new)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                window.imp().change_dialog.take();
            }
        ));
        imp.change_dialog.replace(Some((device_id.clone(), dialog.clone())));
        dialog.present(self);
        if changing {
            self.send(Request::Retries(device_id));
        }
    }

    /// The attempts to show in the FIDO2 PIN dialog after a failure.
    fn change_attempts(&self, device_id: &DeviceId, retries: Option<PinRetries>) -> Attempts {
        let changing = matches!(
            self.imp().devices.borrow().iter().find(|d| d.device_id == *device_id).map(|d| &d.state),
            Some(DeviceState::Ready { info: Some(info), .. }) if info.pin_is_set()
        );
        if changing { format::attempts(retries) } else { Attempts::NotNeeded }
    }

    fn card_dialog_for(&self, device_id: &DeviceId) -> Option<(CardPinKind, Rc<ChangePinDialog>)> {
        match &*self.imp().card_dialog.borrow() {
            Some((r, kind, dialog)) if r == device_id => Some((*kind, dialog.clone())),
            _ => None,
        }
    }

    /// Opens the dialog that changes or unblocks an OpenPGP or PIV secret
    /// of the selected card. The counters are read again first.
    fn ask_for_card_pin(&self, kind: CardPinKind) {
        let imp = self.imp();
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let Some(apps) = self.apps_of(&device_id) else { return };
        let dialog = ChangePinDialog::new(
            kind.dialog(&apps),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                #[upgrade_or]
                Ok(()),
                move |authority, new| window.submit_card_pin(&device_id, kind, authority, new)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                window.imp().card_dialog.take();
            }
        ));
        imp.card_dialog.replace(Some((device_id.clone(), kind, dialog.clone())));
        dialog.present(self);
        // Wait for a fresh count before anything can be typed.
        dialog.set_attempts(Attempts::Reading);
        self.send(Request::CardStatus(device_id));
    }

    /// Checks what was typed in the FIDO2 PIN dialog, then asks for
    /// confirmation.
    fn submit_new_pin(&self, device_id: &DeviceId, min_length: usize, current: Option<Typed>, new: Typed) -> Result<(), String> {
        let new = Pin::new(&new)
            .and_then(|pin| pin.check_new(min_length).map(|()| pin))
            .map_err(|error| format::new_pin_message(error, min_length))?;
        let current = current
            .map(|current| Pin::new(&current))
            .transpose()
            .map_err(|_| gettext("The current PIN is not valid."))?;
        self.confirm_pin_change(PinChange { device_id: device_id.clone(), current, new });
        Ok(())
    }

    /// Checks what was typed in an OpenPGP or PIV dialog, then asks for
    /// confirmation.
    fn submit_card_pin(&self, device_id: &DeviceId, kind: CardPinKind, authority: Option<Typed>, new: Typed) -> Result<(), String> {
        let apps = self.apps_of(device_id).unwrap_or_default();
        let new = Secret::new(&new).map_err(|error| card_pins::secret_message(error, 0, 127))?;
        kind.check_new(&new, &apps)?;
        let Some(Ok(authority)) = authority.as_deref().map(|text| Secret::new(text)) else {
            return Err(gettext("Fill in every field."));
        };
        self.confirm_card_pin(CardPinWrite { device_id: device_id.clone(), kind, authority, new });
        Ok(())
    }

    fn confirm_card_pin(&self, write: CardPinWrite) {
        let question = write.kind.question();
        let on_confirm = glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |write: Confirmed<CardPinWrite>| {
                if let Some((_, dialog)) = window.card_dialog_for(&write.get().device_id) {
                    dialog.set_busy();
                }
                window.set_writing(true);
                window.send(Request::CardPin(write));
            }
        );
        confirm::ask(self, question, write, on_confirm);
    }

    fn confirm_pin_change(&self, change: PinChange) {
        let question = if change.current.is_some() {
            Question {
                heading: gettext("Change the PIN?"),
                body: gettext(
                    "From now on, the security key will only accept the new PIN. \
                     Keep the card in the reader until it is done.",
                ),
                action: gettext("_Change PIN"),
                destructive: false,
            }
        } else {
            Question {
                heading: gettext("Set the PIN?"),
                body: gettext(
                    "Sites will ask for this PIN when you use the security key. \
                     Keep the card in the reader until it is done.",
                ),
                action: gettext("_Set PIN"),
                destructive: false,
            }
        };
        // The alert stacks on top of the PIN dialog.
        let on_confirm = glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |change: Confirmed<PinChange>| {
                if let Some(dialog) = window.change_dialog_for(&change.get().device_id) {
                    dialog.set_busy();
                }
                window.set_writing(true);
                window.send(Request::ChangePin(change));
            }
        );
        confirm::ask(self, question, change, on_confirm);
    }

    /// Moves a switch to match the card, without taking it for a click.
    fn sync_switch(&self, row: &adw::SwitchRow, active: bool) {
        let imp = self.imp();
        if row.is_active() != active {
            imp.syncing.set(true);
            row.set_active(active);
            imp.syncing.set(false);
        }
    }

    /// The switch was clicked: put it back, since it shows what the card
    /// says, and ask whether to change the setting.
    fn always_uv_toggled(&self) {
        let imp = self.imp();
        if imp.syncing.get() {
            return;
        }
        let on = imp.always_uv_row.is_active();
        self.sync_switch(&imp.always_uv_row, !on);
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let keep = gettext("Keep the card in the reader until it is done.");
        let question = if on {
            Question {
                heading: gettext("Always Ask for the PIN?"),
                body: format!("{} {keep}", gettext("Every use of a passkey will need the PIN of the security key.")),
                action: gettext("_Always Ask"),
                destructive: false,
            }
        } else {
            Question {
                heading: gettext("Stop Always Asking for the PIN?"),
                body: format!(
                    "{} {keep}",
                    gettext(
                        "Sites that do not ask for verification could then use some passkeys without the PIN. \
                         On a security key without a button, that can happen without you noticing.",
                    )
                ),
                action: gettext("_Stop Asking"),
                destructive: true,
            }
        };
        confirm::ask(
            self,
            question,
            AlwaysUvChange { device_id, on },
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |change| window.ask_for_setting_pin(PendingSetting::AlwaysUv(change))
            ),
        );
    }

    fn signature_pin_toggled(&self) {
        let imp = self.imp();
        if imp.syncing.get() {
            return;
        }
        let each_signature = imp.openpgp_signature_row.is_active();
        self.sync_switch(&imp.openpgp_signature_row, !each_signature);
        let Some(device_id) = imp.selected.borrow().clone() else { return };
        let keep = gettext("Keep the card in the reader until it is done.");
        let question = if each_signature {
            Question {
                heading: gettext("Ask for the PIN for Each Signature?"),
                body: format!("{} {keep}", gettext("GnuPG will ask for the user PIN every time the card signs.")),
                action: gettext("_Ask Each Time"),
                destructive: false,
            }
        } else {
            Question {
                heading: gettext("Ask for the PIN Only Once?"),
                body: format!(
                    "{} {keep}",
                    gettext("Once the user PIN is entered, the card will sign without asking again until it is removed.")
                ),
                action: gettext("_Ask Once"),
                destructive: true,
            }
        };
        confirm::ask(
            self,
            question,
            SignaturePinChange { device_id, each_signature },
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |change| window.ask_for_setting_pin(PendingSetting::SignaturePin(change))
            ),
        );
    }

    /// Asks for the PIN that an approved change of setting needs, after
    /// reading the attempts left.
    fn ask_for_setting_pin(&self, pending: PendingSetting) {
        let imp = self.imp();
        let device_id = pending.device_id().clone();
        let openpgp = matches!(pending, PendingSetting::SignaturePin(_));
        let purpose = if openpgp { Purpose::OpenPgpSetting } else { Purpose::FidoSetting };
        let dialog = PinDialog::new(
            purpose,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                Ok(()),
                move |text| window.submit_setting_pin(&text)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || {
                let imp = window.imp();
                imp.pin_dialog.take();
                // Closing the dialog abandons the change.
                imp.pending_setting.take();
            }
        ));
        imp.pending_setting.replace(Some(pending));
        imp.pin_dialog.replace(Some((device_id.clone(), dialog.clone())));
        dialog.present(self);
        self.send(if openpgp { Request::CardStatus(device_id) } else { Request::Retries(device_id) });
    }

    /// Checks the PIN typed for a change of setting and sends the change.
    fn submit_setting_pin(&self, text: &str) -> Result<(), String> {
        let imp = self.imp();
        let Some(pending) = imp.pending_setting.take() else { return Ok(()) };
        match pending {
            PendingSetting::AlwaysUv(change) => match pin_dialog::fido_pin(text) {
                Ok(pin) => {
                    self.set_writing(true);
                    self.send(Request::SetAlwaysUv { change, pin });
                }
                Err(message) => {
                    imp.pending_setting.replace(Some(PendingSetting::AlwaysUv(change)));
                    return Err(message);
                }
            },
            PendingSetting::SignaturePin(change) => match Secret::new(text) {
                Ok(admin) => {
                    self.set_writing(true);
                    self.send(Request::SetSignaturePin { change, admin });
                }
                Err(error) => {
                    imp.pending_setting.replace(Some(PendingSetting::SignaturePin(change)));
                    return Err(card_pins::secret_message(error, 0, 127));
                }
            },
        }
        Ok(())
    }

    /// The PIN dialog asking for the PIN of a change of setting on
    /// `device_id`, if it is the OpenPGP admin PIN (`openpgp`) or not.
    fn setting_dialog_for(&self, device_id: &DeviceId, openpgp: bool) -> Option<Rc<PinDialog>> {
        let pending_matches = matches!(
            (&*self.imp().pending_setting.borrow(), openpgp),
            (Some(PendingSetting::SignaturePin(_)), true) | (Some(PendingSetting::AlwaysUv(_)), false)
        );
        if pending_matches { self.pin_dialog_for(device_id) } else { None }
    }

    /// Whether the open PIN dialog asks for the OpenPGP admin PIN, whose
    /// attempts are not the FIDO2 ones.
    fn asks_admin_pin(&self) -> bool {
        matches!(&*self.imp().pending_setting.borrow(), Some(PendingSetting::SignaturePin(_)))
    }

    /// Shows or hides the banner that asks to keep the card in place.
    fn set_writing(&self, writing: bool) {
        let imp = self.imp();
        imp.overview_banner.set_revealed(writing);
        imp.passkeys_banner.set_revealed(writing);
        imp.applets_banner.set_revealed(writing);
    }

    fn toast(&self, message: &str) {
        self.imp().toast_overlay.add_toast(adw::Toast::new(&glib::markup_escape_text(message)));
    }
}

/// Reads an applet file, refusing one too large before loading it.
async fn read_applet_file(file: &gio::File) -> Result<CapFile, String> {
    let info = file
        .query_info_future(gio::FILE_ATTRIBUTE_STANDARD_SIZE, gio::FileQueryInfoFlags::NONE, glib::Priority::DEFAULT)
        .await
        .map_err(|error| error.message().to_owned())?;
    if usize::try_from(info.size()).is_ok_and(|size| size > MAX_FILE_SIZE) {
        return Err(applets::cap_error_message(&CapError::TooLarge));
    }
    let (bytes, _) = file.load_contents_future().await.map_err(|error| error.message().to_owned())?;
    CapFile::parse(&bytes).map_err(|error| applets::cap_error_message(&error))
}

/// A row for a package: its AID and version.
fn package_row(package: &globalplatform::registry::LoadFile) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(applets::hex(&package.aid))
        .subtitle_selectable(true)
        .build();
    if let Some((major, minor)) = package.version {
        row.set_subtitle(&gettext("Version {}").replace("{}", &format!("{major}.{minor}")));
    }
    row
}
