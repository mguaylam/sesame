// SPDX-License-Identifier: GPL-3.0-or-later

//! Talks to cards on background threads, so that the interface never
//! waits for a card.
//!
//! Two threads run behind a [`Service`]: one watches readers and cards, the
//! other owns every connection and answers [`Request`]s. Both report back
//! with [`Event`]s, received on the GLib main loop.
//!
//! PIN tokens never leave the worker thread: the interface can ask for a
//! token to be obtained or dropped, but never sees one. The same goes for
//! the admin keys of a card's security domain once they are given: the
//! worker keeps them until the interface asks it to forget them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ctap2::hid::{self, HidDevice, HidTransport};
use ctap2::pcsc::{Monitor, MonitorCanceller, PcscTransport, Reader};
use ctap2::{
    Authenticator, AuthenticatorInfo, Credential, CredentialId, CredentialsMetadata, Error, Permissions, Pin,
    PinRetries, PinToken, RelyingParty, Status, Transport, TransportError,
};

use globalplatform::keys::TEST_KEY;
use globalplatform::{AdminView, CardInfo, StaticKeys, install, key_change};
use iso7816::{Card, PcscCard, openpgp, piv};

use crate::card_pins::{CardApps, CardPinKind};
use iso7816::Secret;

use crate::catalogue::Entry;
use crate::confirm::{
    AlwaysUvChange, AppletInstall, AppletRemoval, CardPinWrite, Confirmed, Deletion, KeyChange, PinChange, SignaturePinChange,
    TestKeyTrial,
};
use crate::demo::{self, DemoCard};
use crate::device::DeviceId;

/// What the interface asks of the worker.
pub enum Request {
    /// Connect to a security key and read its info and PIN retries.
    Open(DeviceId),
    /// Read the PIN retry counter again.
    Retries(DeviceId),
    /// Exchange a PIN for a token, then list the passkeys.
    Unlock { device_id: DeviceId, pin: Pin },
    /// Drop the PIN token.
    Lock(DeviceId),
    /// Set or change the PIN.
    ChangePin(Confirmed<PinChange>),
    /// Delete a passkey, first exchanging `pin` for a new token if given.
    Delete { deletion: Confirmed<Deletion>, pin: Option<Pin> },
    /// Read the OpenPGP and PIV counters again.
    CardStatus(DeviceId),
    /// Change or unblock an OpenPGP or PIV PIN.
    CardPin(Confirmed<CardPinWrite>),
    /// Switch alwaysUv with a token obtained from `pin`.
    SetAlwaysUv { change: Confirmed<AlwaysUvChange>, pin: Pin },
    /// Switch the OpenPGP signature PIN policy with the admin PIN.
    SetSignaturePin { change: Confirmed<SignaturePinChange>, admin: Secret },
    /// Open a secure channel with these admin keys, once, and read what
    /// the card holds. The worker keeps the keys if the card takes them.
    AdminUnlock { device_id: DeviceId, keys: StaticKeys },
    /// The same with the public factory keys, which the user approved
    /// trying.
    AdminUnlockTestKeys(Confirmed<TestKeyTrial>),
    /// Forget the admin keys of a card.
    AdminForget(DeviceId),
    /// Install an applet with the admin keys given last, in one secure
    /// channel.
    InstallApplet(Confirmed<AppletInstall>),
    /// Replace the admin keys, then check the new ones.
    ChangeAdminKeys(Confirmed<KeyChange>),
    /// Delete an applet or a package with the admin keys given last.
    RemoveApplet(Confirmed<AppletRemoval>),
    /// Disconnect, dropping the PIN token.
    Close(DeviceId),
}

/// What the threads report.
pub enum Event {
    /// The readers and the cards in them changed.
    Readers(Vec<Reader>),
    /// The USB security keys changed.
    HidDevices(Vec<HidDevice>),
    /// The smart card service cannot be reached; the monitor keeps trying.
    ServiceUnavailable,
    /// A security key was opened. `info` is `None` for a card without a
    /// FIDO applet. `admin` is what the card's security domain lets anyone
    /// read, if it has one.
    Opened {
        device_id: DeviceId,
        info: Option<Box<AuthenticatorInfo>>,
        retries: Option<PinRetries>,
        apps: CardApps,
        admin: Option<Box<CardInfo>>,
    },
    /// The card took the admin keys; this is what it holds.
    AdminUnlocked { device_id: DeviceId, view: Box<AdminView> },
    /// The admin keys were not taken, or reading failed. The worker no
    /// longer holds any key for this card.
    AdminFailed { device_id: DeviceId, error: globalplatform::Error },
    /// An applet was installed; `view` is the card read again.
    AppletInstalled { device_id: DeviceId, entry: &'static Entry, view: Box<AdminView> },
    /// Installing an applet failed.
    AppletInstallFailed { device_id: DeviceId, entry: &'static Entry, failure: install::Failure },
    /// The admin keys were replaced and proved; `view` is the card read
    /// with the new ones.
    AdminKeysChanged { device_id: DeviceId, view: Box<AdminView>, old_set_remains: bool },
    /// Replacing the admin keys failed.
    AdminKeysChangeFailed { device_id: DeviceId, failure: key_change::Failure },
    /// An applet or package was deleted; `view` is the card read again.
    AppletRemoved { device_id: DeviceId, name: String, view: Box<AdminView> },
    /// Deleting an applet or package failed.
    AppletRemovalFailed { device_id: DeviceId, name: String, error: globalplatform::Error },
    /// The OpenPGP and PIV counters were read.
    CardStatus { device_id: DeviceId, apps: CardApps },
    /// An OpenPGP or PIV PIN was changed or unblocked.
    CardPinChanged { device_id: DeviceId, kind: CardPinKind, apps: CardApps },
    /// An OpenPGP or PIV PIN change failed; `apps` holds the counters read
    /// afterwards.
    CardPinFailed { device_id: DeviceId, kind: CardPinKind, error: iso7816::Error, apps: CardApps },
    /// The PIN retry counter was read.
    Retries { device_id: DeviceId, retries: PinRetries },
    /// The PIN was accepted and the passkeys were read.
    Unlocked { device_id: DeviceId, passkeys: Passkeys, retries: Option<PinRetries> },
    /// The PIN was set or changed.
    PinChanged { device_id: DeviceId, info: Box<AuthenticatorInfo>, retries: Option<PinRetries> },
    /// A passkey was deleted.
    Deleted { device_id: DeviceId, credential: CredentialId },
    /// The key wants the PIN again before it deletes: the token was spent
    /// by an earlier write, or the PIN given was refused (`error`). The
    /// approved deletion comes back, to be sent again with a PIN.
    DeleteNeedsPin { deletion: Confirmed<Deletion>, error: Option<Error>, retries: Option<PinRetries> },
    /// alwaysUv now has the value asked for.
    AlwaysUvSet { device_id: DeviceId, info: Box<AuthenticatorInfo>, retries: Option<PinRetries> },
    /// Switching alwaysUv failed. The approved change comes back, so that
    /// the user can try another PIN; `retries` is read again.
    AlwaysUvFailed { change: Confirmed<AlwaysUvChange>, error: Error, retries: Option<PinRetries> },
    /// The signature PIN policy now has the value asked for.
    SignaturePinSet { device_id: DeviceId, apps: CardApps },
    /// Switching the signature PIN policy failed. The approved change comes
    /// back; `apps` holds the counters read afterwards.
    SignaturePinFailed { change: Confirmed<SignaturePinChange>, error: iso7816::Error, apps: CardApps },
    /// A request failed. `retries` is read again after any PIN failure.
    Failed { device_id: DeviceId, operation: Operation, error: Error, retries: Option<PinRetries> },
}

/// Which request an [`Event::Failed`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Open,
    Retries,
    Unlock,
    ChangePin,
    Delete,
}

/// The passkeys on a card, by site.
pub struct Passkeys {
    pub metadata: Option<CredentialsMetadata>,
    pub sites: Vec<(RelyingParty, Vec<Credential>)>,
}

/// The background threads. Dropping it stops them and wipes every token.
pub struct Service {
    requests: Option<mpsc::Sender<Request>>,
    worker: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    canceller: Arc<Mutex<Option<MonitorCanceller>>>,
}

impl Service {
    /// Starts the threads. In demo mode, only the worker starts, and the
    /// demo keys are listed once.
    pub fn start() -> (Self, async_channel::Receiver<Event>) {
        let (events, receiver) = async_channel::unbounded();
        let (requests, incoming) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let canceller = Arc::new(Mutex::new(None));
        let demo = demo::enabled();

        let worker = thread::Builder::new()
            .name("sesame-worker".into())
            .spawn({
                let events = events.clone();
                move || Worker { demo, ..Worker::default() }.run(&incoming, &events)
            })
            .expect("the worker thread starts");
        if demo {
            log::info!("demo mode: no reader or USB key is opened");
            let _ = events.send_blocking(Event::Readers(demo::readers()));
            let _ = events.send_blocking(Event::HidDevices(demo::hid_devices()));
            let service = Self { requests: Some(requests), worker: Some(worker), stop, canceller };
            return (service, receiver);
        }
        thread::Builder::new()
            .name("sesame-monitor".into())
            .spawn({
                let (events, stop, canceller) = (events.clone(), stop.clone(), canceller.clone());
                move || watch(&events, &stop, &canceller)
            })
            .expect("the monitor thread starts");
        thread::Builder::new()
            .name("sesame-hid".into())
            .spawn({
                let stop = stop.clone();
                move || watch_hid(&events, &stop)
            })
            .expect("the HID thread starts");

        let service = Self { requests: Some(requests), worker: Some(worker), stop, canceller };
        (service, receiver)
    }

    /// Queues a request for the worker.
    pub fn send(&self, request: Request) {
        if let Some(requests) = &self.requests {
            // The worker only stops when the service is dropped.
            let _ = requests.send(request);
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(canceller) = self.canceller.lock().expect("monitor lock").as_ref() {
            canceller.cancel();
        }
        // Closing the channel ends the worker, which drops its sessions and
        // with them every PIN token. Wait for that to happen.
        self.requests.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Watches readers until stopped, reconnecting to the smart card service
/// whenever it goes away.
fn watch(events: &async_channel::Sender<Event>, stop: &AtomicBool, canceller: &Mutex<Option<MonitorCanceller>>) {
    while !stop.load(Ordering::SeqCst) {
        let mut monitor = match Monitor::new() {
            Ok(monitor) => monitor,
            Err(error) => {
                log::warn!("cannot reach the smart card service: {error}");
                if events.send_blocking(Event::ServiceUnavailable).is_err() {
                    return;
                }
                pause(stop);
                continue;
            }
        };
        *canceller.lock().expect("monitor lock") = Some(monitor.canceller());
        if stop.load(Ordering::SeqCst) {
            return;
        }
        loop {
            match monitor.wait() {
                Ok(true) => {
                    if events.send_blocking(Event::Readers(monitor.readers())).is_err() {
                        return;
                    }
                }
                Ok(false) => return,
                Err(error) => {
                    log::warn!("lost the smart card service: {error}");
                    if events.send_blocking(Event::ServiceUnavailable).is_err() {
                        return;
                    }
                    break;
                }
            }
        }
        canceller.lock().expect("monitor lock").take();
        pause(stop);
    }
}

/// Follows USB security keys. hidraw nodes come and go rarely, and
/// listing them is a few reads in sysfs, so once a second is plenty.
fn watch_hid(events: &async_channel::Sender<Event>, stop: &AtomicBool) {
    let mut known = None;
    while !stop.load(Ordering::SeqCst) {
        let devices = hid::devices();
        if known.as_ref() != Some(&devices) {
            known = Some(devices.clone());
            if events.send_blocking(Event::HidDevices(devices)).is_err() {
                return;
            }
        }
        for _ in 0..10 {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Waits two seconds, or less if asked to stop.
fn pause(stop: &AtomicBool) {
    for _ in 0..20 {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

struct Session {
    authenticator: Authenticator<Box<dyn Transport + Send>>,
    token: Option<PinToken>,
}

/// A link to a card's OpenPGP and PIV applications and its security
/// domain.
enum CardLink {
    Pcsc(PcscCard),
    Demo(Box<DemoCard>),
}

impl CardLink {
    fn transaction<R, E: From<iso7816::Error>>(&mut self, work: impl FnOnce(&mut dyn Card) -> Result<R, E>) -> Result<R, E> {
        match self {
            Self::Pcsc(card) => card.transaction(work),
            Self::Demo(card) => work(card.as_mut()),
        }
    }
}

#[derive(Default)]
struct Worker {
    /// Whether to open the demo keys rather than real ones.
    demo: bool,
    sessions: HashMap<DeviceId, Session>,
    /// Cards with an OpenPGP or PIV application or a security domain.
    cards: HashMap<DeviceId, CardLink>,
    /// What each card's security domain lets anyone read.
    admin_info: HashMap<DeviceId, CardInfo>,
    /// The admin keys each card took, until the interface asks to forget
    /// them.
    admin_keys: HashMap<DeviceId, StaticKeys>,
}

impl Worker {
    fn run(mut self, requests: &mpsc::Receiver<Request>, events: &async_channel::Sender<Event>) {
        for request in requests {
            if let Some(event) = self.handle(request)
                && events.send_blocking(event).is_err()
            {
                break;
            }
        }
    }

    fn handle(&mut self, request: Request) -> Option<Event> {
        match request {
            Request::Open(device_id) => Some(match self.open(&device_id) {
                Ok((info, retries, apps)) => {
                    let admin = self.admin_info.get(&device_id).cloned().map(Box::new);
                    Event::Opened { device_id, info: info.map(Box::new), retries, apps, admin }
                }
                Err(error) => self.failed(device_id, Operation::Open, error),
            }),
            Request::Retries(device_id) => Some(match self.session(&device_id).and_then(|s| s.authenticator.pin_retries()) {
                Ok(retries) => Event::Retries { device_id, retries },
                Err(error) => self.failed(device_id, Operation::Retries, error),
            }),
            Request::Unlock { device_id, pin } => Some(match self.unlock(&device_id, pin) {
                Ok(passkeys) => {
                    let retries = self.session(&device_id).and_then(|s| s.authenticator.pin_retries()).ok();
                    Event::Unlocked { device_id, passkeys, retries }
                }
                Err(error) => self.failed(device_id, Operation::Unlock, error),
            }),
            Request::Lock(device_id) => {
                if let Some(session) = self.sessions.get_mut(&device_id) {
                    session.token = None;
                }
                None
            }
            Request::Close(device_id) => {
                self.sessions.remove(&device_id);
                self.cards.remove(&device_id);
                self.admin_info.remove(&device_id);
                self.admin_keys.remove(&device_id);
                None
            }
            Request::AdminUnlock { device_id, keys } => Some(self.admin_unlock(device_id, keys)),
            Request::AdminUnlockTestKeys(trial) => {
                let TestKeyTrial { device_id } = trial.into_inner();
                let keys = StaticKeys::new(&TEST_KEY, &TEST_KEY, &TEST_KEY).expect("the test keys are valid");
                Some(self.admin_unlock(device_id, keys))
            }
            Request::AdminForget(device_id) => {
                self.admin_keys.remove(&device_id);
                None
            }
            Request::InstallApplet(install) => Some(self.install_applet(install)),
            Request::RemoveApplet(removal) => Some(self.remove_applet(removal)),
            Request::ChangeAdminKeys(change) => Some(self.change_admin_keys(change)),
            Request::CardStatus(device_id) => {
                let apps = self.card_apps(&device_id);
                Some(Event::CardStatus { device_id, apps })
            }
            Request::CardPin(write) => {
                let CardPinWrite { device_id, kind, authority, new } = write.into_inner();
                let result = match self.cards.get_mut(&device_id) {
                    Some(card) => card.transaction(|card| kind.run(card, &authority, &new)),
                    None => Err(iso7816::Error::Removed),
                };
                drop((authority, new));
                let apps = self.card_apps(&device_id);
                Some(match result {
                    Ok(()) => Event::CardPinChanged { device_id, kind, apps },
                    Err(error) => {
                        log::debug!("{kind:?} failed: {error}");
                        Event::CardPinFailed { device_id, kind, error, apps }
                    }
                })
            }
            Request::ChangePin(change) => {
                let PinChange { device_id, current, new } = change.into_inner();
                let result = self.change_pin(&device_id, current, new);
                Some(match result {
                    Ok((info, retries)) => Event::PinChanged { device_id, info: Box::new(info), retries },
                    Err(error) => self.failed(device_id, Operation::ChangePin, error),
                })
            }
            Request::Delete { deletion, pin } => Some(self.delete(deletion, pin)),
            Request::SetAlwaysUv { change, pin } => Some(self.set_always_uv(change, pin)),
            Request::SetSignaturePin { change, admin } => {
                let SignaturePinChange { device_id, each_signature } = change.get();
                let device_id = device_id.clone();
                let result = match self.cards.get_mut(&device_id) {
                    Some(card) => card.transaction(|card| openpgp::set_pin_for_each_signature(card, &admin, *each_signature)),
                    None => Err(iso7816::Error::Removed),
                };
                drop(admin);
                let apps = self.card_apps(&device_id);
                Some(match result {
                    Ok(()) => Event::SignaturePinSet { device_id, apps },
                    Err(error) => {
                        log::debug!("setting the signature PIN policy failed: {error}");
                        Event::SignaturePinFailed { change, error, apps }
                    }
                })
            }
        }
    }

    /// Opens one secure channel with `keys` and reads what the card holds.
    /// Never retried: a failure drops the keys.
    fn admin_unlock(&mut self, device_id: DeviceId, keys: StaticKeys) -> Event {
        self.admin_keys.remove(&device_id);
        let scp02_i = self.scp02_i(&device_id);
        let result = match self.cards.get_mut(&device_id) {
            Some(card) => card.transaction(|card| globalplatform::read_admin(card, &keys, scp02_i)),
            None => Err(globalplatform::Error::Card(iso7816::Error::Removed)),
        };
        match result {
            Ok(view) => {
                self.admin_keys.insert(device_id.clone(), keys);
                Event::AdminUnlocked { device_id, view: Box::new(view) }
            }
            Err(error) => {
                drop(keys);
                log::debug!("opening a secure channel failed: {error}");
                Event::AdminFailed { device_id, error }
            }
        }
    }

    /// Installs an applet through one secure channel opened with the keys
    /// that unlocked the card.
    fn install_applet(&mut self, install: Confirmed<AppletInstall>) -> Event {
        let AppletInstall { device_id, entry, cap, instance } = install.get();
        let (device_id, entry) = (device_id.clone(), *entry);
        let scp02_i = self.scp02_i(&device_id);
        let not_unlocked = || install::Failure {
            step: install::Step::Announce,
            error: globalplatform::Error::Malformed("the admin keys were forgotten"),
            cleanup: install::Cleanup::NotNeeded,
        };
        let result = match (self.cards.get_mut(&device_id), self.admin_keys.get(&device_id)) {
            (Some(card), Some(keys)) => {
                let plan = install::Plan {
                    cap,
                    applet: cap.applets.first().map(Vec::as_slice).unwrap_or_default(),
                    instance,
                    privileges: 0x00,
                    parameters: &[],
                };
                card.transaction(|card| -> Result<_, globalplatform::Error> {
                    let mut session = globalplatform::scp::open(card, keys, scp02_i)?;
                    Ok(install::install(&mut session, &plan))
                })
                .unwrap_or_else(|error| {
                    Err(install::Failure { step: install::Step::Announce, error, cleanup: install::Cleanup::NotNeeded })
                })
            }
            _ => Err(not_unlocked()),
        };
        match result {
            Ok(view) => Event::AppletInstalled { device_id, entry, view: Box::new(view) },
            Err(failure) => {
                log::debug!("installing an applet failed: {failure}");
                Event::AppletInstallFailed { device_id, entry, failure }
            }
        }
    }

    /// Replaces the admin keys with those of `change`. The new keys are
    /// kept only once proved; if the card took them without proving them,
    /// both sets are forgotten.
    fn change_admin_keys(&mut self, change: Confirmed<KeyChange>) -> Event {
        let KeyChange { device_id, keys } = change.into_inner();
        let scp02_i = self.scp02_i(&device_id);
        let result = match (self.cards.get_mut(&device_id), self.admin_keys.get(&device_id)) {
            (Some(card), Some(current)) => {
                card.transaction(|card| Ok::<_, iso7816::Error>(key_change::change_keys(card, current, keys, scp02_i)))
                    .unwrap_or_else(|error| Err(key_change::Failure::NothingChanged(error.into())))
            }
            _ => Err(key_change::Failure::NothingChanged(globalplatform::Error::Malformed(
                "the admin keys were forgotten",
            ))),
        };
        match result {
            Ok(changed) => {
                self.admin_keys.insert(device_id.clone(), changed.keys);
                Event::AdminKeysChanged {
                    device_id,
                    view: Box::new(changed.view),
                    old_set_remains: changed.old_set_remains,
                }
            }
            Err(failure) => {
                log::debug!("changing the admin keys failed: {failure:?}");
                if matches!(failure, key_change::Failure::Unverified(_)) {
                    self.admin_keys.remove(&device_id);
                }
                Event::AdminKeysChangeFailed { device_id, failure }
            }
        }
    }

    /// Deletes an applet or a package through one secure channel opened
    /// with the keys that unlocked the card.
    fn remove_applet(&mut self, removal: Confirmed<AppletRemoval>) -> Event {
        let AppletRemoval { device_id, name, aid, related } = removal.get();
        let (device_id, name) = (device_id.clone(), name.clone());
        let scp02_i = self.scp02_i(&device_id);
        let result = match (self.cards.get_mut(&device_id), self.admin_keys.get(&device_id)) {
            (Some(card), Some(keys)) => card.transaction(|card| {
                let mut session = globalplatform::scp::open(card, keys, scp02_i)?;
                install::remove(&mut session, aid, *related)
            }),
            _ => Err(globalplatform::Error::Malformed("the admin keys were forgotten")),
        };
        match result {
            Ok(view) => Event::AppletRemoved { device_id, name, view: Box::new(view) },
            Err(error) => {
                log::debug!("deleting an applet failed: {error}");
                Event::AppletRemovalFailed { device_id, name, error }
            }
        }
    }

    /// The `i` parameter of SCP02 the card announced, if it did.
    fn scp02_i(&self, device_id: &DeviceId) -> Option<u8> {
        self.admin_info
            .get(device_id)
            .and_then(|info| info.recognition.given())
            .and_then(|recognition| recognition.protocols.iter().find(|p| p.scp == 2))
            .map(|p| p.i)
    }

    fn set_always_uv(&mut self, change: Confirmed<AlwaysUvChange>, pin: Pin) -> Event {
        let AlwaysUvChange { device_id, on } = change.get();
        let (device_id, on) = (device_id.clone(), *on);
        let result = self.session(&device_id).and_then(|session| {
            // A new token replaces the one that lists passkeys.
            session.token = None;
            let token = session.authenticator.pin_token(&pin, Permissions::AUTHENTICATOR_CONFIG);
            drop(pin);
            session.authenticator.set_always_uv(&token?, on)?;
            let retries = session.authenticator.pin_retries().ok();
            Ok((session.authenticator.info().clone(), retries))
        });
        match result {
            Ok((info, retries)) => Event::AlwaysUvSet { device_id, info: Box::new(info), retries },
            Err(error) => {
                log::debug!("switching alwaysUv failed: {error}");
                if let Error::Transport(TransportError::Removed | TransportError::NotFido) = error {
                    self.sessions.remove(&device_id);
                }
                let retries = self.sessions.get_mut(&device_id).and_then(|s| s.authenticator.pin_retries().ok());
                Event::AlwaysUvFailed { change, error, retries }
            }
        }
    }

    fn open(&mut self, device_id: &DeviceId) -> Result<(Option<AuthenticatorInfo>, Option<PinRetries>, CardApps), Error> {
        self.sessions.remove(device_id);
        self.cards.remove(device_id);
        self.admin_info.remove(device_id);
        self.admin_keys.remove(device_id);

        // Read OpenPGP, PIV and the security domain first: selecting them
        // deselects the FIDO applet, which the FIDO transport then selects
        // again.
        if self.demo {
            if let Some(card) = demo::card(device_id) {
                self.cards.insert(device_id.clone(), CardLink::Demo(Box::new(card)));
            }
        } else if let DeviceId::Pcsc(reader) = device_id
            && let Ok(card) = PcscCard::connect(reader)
        {
            self.cards.insert(device_id.clone(), CardLink::Pcsc(card));
        }
        let apps = self.card_apps(device_id);
        // What the security domain shows without keys: SELECT and GET
        // DATA only.
        if let Some(info) = self.cards.get_mut(device_id).and_then(|card| card.transaction(globalplatform::read_info).ok()) {
            self.admin_info.insert(device_id.clone(), info);
        }
        let admin = self.admin_info.contains_key(device_id);
        if apps.is_empty() && !admin {
            self.cards.remove(device_id);
        }

        let transport: Result<Box<dyn Transport + Send>, TransportError> = match device_id {
            _ if self.demo => demo::authenticator(device_id),
            DeviceId::Pcsc(reader) => PcscTransport::connect(reader).map(|t| Box::new(t) as _),
            DeviceId::Hid(path) => HidTransport::open(path).map(|t| Box::new(t) as _),
        };
        let authenticator = transport.map_err(Error::from).and_then(Authenticator::new);
        let mut authenticator = match authenticator {
            Ok(authenticator) => authenticator,
            // A card without a FIDO applet is still useful if it has OpenPGP,
            // PIV or a security domain, even if nothing is installed yet.
            Err(Error::Transport(TransportError::NotFido)) if !apps.is_empty() || admin => {
                return Ok((None, None, apps));
            }
            Err(error) => return Err(error),
        };
        let info = authenticator.info().clone();
        let retries = if info.supports_pin() { authenticator.pin_retries().ok() } else { None };
        self.sessions.insert(device_id.clone(), Session { authenticator, token: None });
        Ok((Some(info), retries, apps))
    }

    /// Reads the OpenPGP and PIV counters, if the card has those
    /// applications.
    fn card_apps(&mut self, device_id: &DeviceId) -> CardApps {
        let Some(card) = self.cards.get_mut(device_id) else {
            return CardApps::default();
        };
        CardApps {
            openpgp: card.transaction(openpgp::status).ok(),
            piv: card.transaction(piv::status).ok(),
        }
    }

    fn change_pin(
        &mut self,
        device_id: &DeviceId,
        current: Option<Pin>,
        new: Pin,
    ) -> Result<(AuthenticatorInfo, Option<PinRetries>), Error> {
        let session = self.session(device_id)?;
        // Every token dies with the old PIN.
        session.token = None;
        let authenticator = &mut session.authenticator;
        match &current {
            Some(current) => authenticator.change_pin(current, &new)?,
            None => authenticator.set_pin(&new)?,
        }
        drop((current, new));
        let _ = authenticator.refresh_info();
        let retries = authenticator.pin_retries().ok();
        Ok((authenticator.info().clone(), retries))
    }

    fn delete(&mut self, deletion: Confirmed<Deletion>, pin: Option<Pin>) -> Event {
        let device_id = deletion.get().device_id.clone();
        let with_pin = pin.is_some();
        let result = self.session(&device_id).and_then(|session| {
            if let Some(pin) = pin {
                session.token = None;
                let token = session.authenticator.pin_token(&pin, Permissions::CREDENTIAL_MANAGEMENT);
                drop(pin);
                session.token = Some(token?);
            }
            let token = session.token.as_ref().ok_or(Error::Status(Status::PinAuthInvalid))?;
            // On success the token is kept: if the key spent it, the next
            // write says so and the PIN is asked for again.
            session.authenticator.delete_credential(token, &deletion.get().credential)
        });
        match result {
            Ok(()) => Event::Deleted { device_id, credential: deletion.into_inner().credential },
            Err(error) => {
                let refused_pin = with_pin
                    && matches!(error.status(), Some(Status::PinInvalid | Status::PinBlocked | Status::PinAuthBlocked));
                let spent_token = !with_pin && error.status() == Some(Status::PinAuthInvalid);
                if refused_pin || spent_token {
                    let session = self.sessions.get_mut(&device_id);
                    let retries = session.and_then(|s| {
                        s.token = None;
                        s.authenticator.pin_retries().ok()
                    });
                    Event::DeleteNeedsPin { deletion, error: refused_pin.then_some(error), retries }
                } else {
                    self.failed(device_id, Operation::Delete, error)
                }
            }
        }
    }

    fn session(&mut self, device_id: &DeviceId) -> Result<&mut Session, Error> {
        self.sessions.get_mut(device_id).ok_or(Error::Transport(TransportError::Removed))
    }

    fn unlock(&mut self, device_id: &DeviceId, pin: Pin) -> Result<Passkeys, Error> {
        let session = self.session(device_id)?;
        session.token = None;
        let token = session.authenticator.pin_token(&pin, Permissions::CREDENTIAL_MANAGEMENT);
        drop(pin);
        let token = session.token.insert(token?);

        let authenticator = &mut session.authenticator;
        let metadata = authenticator.credentials_metadata(token).ok();
        let mut sites = Vec::new();
        for party in authenticator.relying_parties(token)? {
            let credentials = authenticator.credentials(token, &party)?;
            sites.push((party, credentials));
        }
        Ok(Passkeys { metadata, sites })
    }

    /// Builds a failure event, after forgetting what the error invalidated.
    fn failed(&mut self, device_id: DeviceId, operation: Operation, error: Error) -> Event {
        if let Some(session) = self.sessions.get_mut(&device_id) {
            session.token = None;
        }
        if let Error::Transport(TransportError::Removed | TransportError::NotFido) = error {
            self.sessions.remove(&device_id);
        }
        if let Error::Transport(TransportError::ServiceUnavailable) = error {
            self.sessions.clear();
        }
        // After a PIN failure, read the counter again: it is what the
        // interface must show before the next attempt.
        let retries = match (operation, error.status()) {
            (Operation::Unlock | Operation::ChangePin, Some(_)) => {
                self.sessions.get_mut(&device_id).and_then(|s| s.authenticator.pin_retries().ok())
            }
            _ => None,
        };
        log::debug!("{operation:?} failed: {error}");
        Event::Failed { device_id, operation, error, retries }
    }
}
