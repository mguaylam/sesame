// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use ctap2::hid::HidDevice;
use ctap2::pcsc::Reader;
use ctap2::{AuthenticatorInfo, CredentialId, PinRetries};
use gtk::{gio, glib};

use crate::change_pin_dialog::ChangePinDialog;
use crate::config::APP_ID;
use crate::confirm::{self, Confirmed, Deletion, PinChange, Question};
use crate::device::DeviceId;
use crate::format;
use crate::i18n::gettext;
use crate::pin_dialog::{PinDialog, Purpose};
use crate::service::{Event, Operation, Passkeys, Request, Service};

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
    row: adw::ActionRow,
    state: DeviceState,
}

/// A passkey on screen, with what it takes to remove it.
struct PasskeyRow {
    credential: CredentialId,
    row: adw::ActionRow,
    group: adw::PreferencesGroup,
}

enum DeviceState {
    Opening,
    Ready { info: Box<AuthenticatorInfo>, retries: Option<PinRetries> },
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
        pub pin_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub pin_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub pin_row_arrow: TemplateChild<gtk::Image>,
        #[template_child]
        pub overview_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub passkeys_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub passkeys_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub passkeys_row: TemplateChild<adw::ActionRow>,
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
        /// An approved deletion waiting for the PIN.
        pub pending_deletion: RefCell<Option<Confirmed<Deletion>>>,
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
        imp.pin_row.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.ask_for_new_pin()
        ));
        imp.device_view.connect_popped(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, page| {
                if page == &*window.imp().passkeys_nav_page {
                    window.lock();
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
            Event::Opened { device_id, info, retries } => {
                self.set_state(&device_id, DeviceState::Ready { info, retries });
            }
            Event::Retries { device_id, retries } => {
                self.set_retries(&device_id, Some(retries));
                if let Some(dialog) = self.pin_dialog_for(&device_id) {
                    dialog.set_retries(Some(retries));
                }
                if let Some(dialog) = self.change_dialog_for(&device_id) {
                    dialog.set_retries(Some(retries));
                }
            }
            Event::PinChanged { device_id, info, retries } => {
                self.set_writing(false);
                let was_set = matches!(
                    self.imp().devices.borrow().iter().find(|d| d.device_id == device_id).map(|d| &d.state),
                    Some(DeviceState::Ready { info, .. }) if info.pin_is_set()
                );
                if let Some(dialog) = self.change_dialog_for(&device_id) {
                    dialog.close();
                }
                self.set_state(&device_id, DeviceState::Ready { info, retries });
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
                    (Some(dialog), Some(error)) => dialog.fail(&format::error(&error), retries),
                    (Some(dialog), None) => dialog.set_retries(retries),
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
                            Some(dialog) => dialog.fail(&message, retries),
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
                            dialog.fail(&message, retries);
                        } else if let Some(dialog) = self.pin_dialog_for(&device_id) {
                            dialog.fail(&message, retries);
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
                    row: adw::ActionRow::new(),
                    state: DeviceState::Opening,
                });
            }
        }
        self.select_first();
        self.show_selected();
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
        imp.devices.borrow_mut().push(device);
        self.send(Request::Open(device_id));
    }

    /// On a wide window, shows the first device rather than nothing.
    fn select_first(&self) {
        let imp = self.imp();
        if imp.device_list.selected_row().is_none() && !imp.split_view.is_collapsed() {
            let first = imp.devices.borrow().first().map(|d| d.row.clone());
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
        self.send(Request::Close(device_id.clone()));

        if let Some(dialog) = self.pin_dialog_for(device_id) {
            dialog.close();
        }
        if let Some(dialog) = self.change_dialog_for(device_id) {
            dialog.close();
        }
        if imp.unlocked.borrow().as_ref() == Some(device_id) {
            imp.device_view.pop_to_tag("overview");
            self.toast(&gettext("The security key was removed. Its passkeys are no longer shown."));
        }
        if imp.selected.borrow().as_ref() == Some(device_id) {
            imp.selected.replace(None);
        }
    }

    fn service_unavailable(&self) {
        let imp = self.imp();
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
            device.row.set_subtitle(&match &device.state {
                DeviceState::Opening => gettext("Reading…"),
                DeviceState::Ready { info, .. } => format::versions(info),
                DeviceState::Failed { message } => message.clone(),
            });
        }
        self.show_selected();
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
            DeviceState::Ready { info, retries } => {
                self.show_info(device, info, *retries);
                imp.overview_stack.set_visible_child_name("device");
            }
        }
    }

    fn show_info(&self, device: &Device, info: &AuthenticatorInfo, retries: Option<PinRetries>) {
        let imp = self.imp();
        imp.pin_group.set_visible(info.supports_pin());
        imp.pin_row.set_subtitle(&format::pin_state(info, retries));
        // A first PIN can always be set; changing needs a usable PIN.
        let can_edit = !info.pin_is_set() || format::pin_usable(info, retries);
        imp.pin_row.set_activatable(can_edit);
        imp.pin_row_arrow.set_visible(can_edit);

        imp.passkeys_group.set_visible(info.supports_credential_management());
        let usable = format::pin_usable(info, retries);
        imp.passkeys_row.set_sensitive(usable);
        imp.passkeys_row.set_subtitle(&if !info.pin_is_set() {
            gettext("A PIN is needed to see them")
        } else if usable {
            gettext("Unlock with the PIN to see them")
        } else {
            gettext("Unavailable until the PIN can be used again")
        });

        let set = |row: &adw::ActionRow, value: Option<String>| {
            row.set_visible(value.as_ref().is_some_and(|v| !v.is_empty()));
            row.set_subtitle(value.as_deref().unwrap_or_default());
        };
        set(&imp.versions_row, Some(format::versions(info)));
        set(&imp.storage_row, info.remaining_discoverable_credentials.map(format::room));
        set(&imp.algorithms_row, Some(format::algorithms(info)));
        set(&imp.extensions_row, Some(info.extensions.join(", ")));
        set(&imp.aaguid_row, Some(format::aaguid(info)));
        set(&imp.firmware_row, info.firmware_version.map(|v| v.to_string()));
        set(&imp.reader_row, Some(format::connection(&device.device_id)));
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
            move |pin| window.send(Request::Unlock { device_id: device_id.clone(), pin })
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
                move |pin| {
                    let Some(deletion) = window.imp().pending_deletion.take() else { return };
                    window.set_writing(true);
                    window.send(Request::Delete { deletion, pin: Some(pin) });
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
        dialog.set_retries(retries);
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
            Some(Device { state: DeviceState::Ready { info, .. }, .. }) => (info.pin_is_set(), info.min_pin_length()),
            _ => return,
        };
        let dialog = ChangePinDialog::new(
            changing,
            min_length,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                device_id,
                move |current, new| window.confirm_pin_change(PinChange { device_id: device_id.clone(), current, new })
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

    /// Shows or hides the banner that asks to keep the card in place.
    fn set_writing(&self, writing: bool) {
        let imp = self.imp();
        imp.overview_banner.set_revealed(writing);
        imp.passkeys_banner.set_revealed(writing);
    }

    fn toast(&self, message: &str) {
        self.imp().toast_overlay.add_toast(adw::Toast::new(&glib::markup_escape_text(message)));
    }
}
