// SPDX-License-Identifier: GPL-3.0-or-later

//! Talks to cards on background threads, so that the interface never
//! waits for a card.
//!
//! Two threads run behind a [`Service`]: one watches readers and cards, the
//! other owns every connection and answers [`Request`]s. Both report back
//! with [`Event`]s, received on the GLib main loop.
//!
//! PIN tokens never leave the worker thread: the interface can ask for a
//! token to be obtained or dropped, but never sees one.

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ctap2::pcsc::{Monitor, MonitorCanceller, PcscTransport, Reader};
use ctap2::{
    Authenticator, AuthenticatorInfo, Credential, CredentialId, CredentialsMetadata, Error, Permissions, Pin,
    PinRetries, PinToken, RelyingParty, Status, TransportError,
};

use crate::confirm::{Confirmed, Deletion, PinChange};

/// What the interface asks of the worker.
pub enum Request {
    /// Connect to the card in a reader and read its info and PIN retries.
    Open(CString),
    /// Read the PIN retry counter again.
    Retries(CString),
    /// Exchange a PIN for a token, then list the passkeys.
    Unlock { reader: CString, pin: Pin },
    /// Drop the PIN token.
    Lock(CString),
    /// Set or change the PIN.
    ChangePin(Confirmed<PinChange>),
    /// Delete a passkey, first exchanging `pin` for a new token if given.
    Delete { deletion: Confirmed<Deletion>, pin: Option<Pin> },
    /// Disconnect, dropping the PIN token.
    Close(CString),
}

/// What the threads report.
pub enum Event {
    /// The readers and the cards in them changed.
    Readers(Vec<Reader>),
    /// The smart card service cannot be reached; the monitor keeps trying.
    ServiceUnavailable,
    /// A card was opened.
    Opened { reader: CString, info: Box<AuthenticatorInfo>, retries: Option<PinRetries> },
    /// The PIN retry counter was read.
    Retries { reader: CString, retries: PinRetries },
    /// The PIN was accepted and the passkeys were read.
    Unlocked { reader: CString, passkeys: Passkeys, retries: Option<PinRetries> },
    /// The PIN was set or changed.
    PinChanged { reader: CString, info: Box<AuthenticatorInfo>, retries: Option<PinRetries> },
    /// A passkey was deleted.
    Deleted { reader: CString, credential: CredentialId },
    /// The key wants the PIN again before it deletes: the token was spent
    /// by an earlier write, or the PIN given was refused (`error`). The
    /// approved deletion comes back, to be sent again with a PIN.
    DeleteNeedsPin { deletion: Confirmed<Deletion>, error: Option<Error>, retries: Option<PinRetries> },
    /// A request failed. `retries` is read again after any PIN failure.
    Failed { reader: CString, operation: Operation, error: Error, retries: Option<PinRetries> },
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
    /// Starts both threads.
    pub fn start() -> (Self, async_channel::Receiver<Event>) {
        let (events, receiver) = async_channel::unbounded();
        let (requests, incoming) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let canceller = Arc::new(Mutex::new(None));

        let worker = thread::Builder::new()
            .name("sesame-worker".into())
            .spawn({
                let events = events.clone();
                move || Worker::default().run(&incoming, &events)
            })
            .expect("the worker thread starts");
        thread::Builder::new()
            .name("sesame-monitor".into())
            .spawn({
                let (stop, canceller) = (stop.clone(), canceller.clone());
                move || watch(&events, &stop, &canceller)
            })
            .expect("the monitor thread starts");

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
    authenticator: Authenticator<PcscTransport>,
    token: Option<PinToken>,
}

#[derive(Default)]
struct Worker {
    sessions: HashMap<CString, Session>,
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
            Request::Open(reader) => Some(match self.open(&reader) {
                Ok((info, retries)) => Event::Opened { reader, info: Box::new(info), retries },
                Err(error) => self.failed(reader, Operation::Open, error),
            }),
            Request::Retries(reader) => Some(match self.session(&reader).and_then(|s| s.authenticator.pin_retries()) {
                Ok(retries) => Event::Retries { reader, retries },
                Err(error) => self.failed(reader, Operation::Retries, error),
            }),
            Request::Unlock { reader, pin } => Some(match self.unlock(&reader, pin) {
                Ok(passkeys) => {
                    let retries = self.session(&reader).and_then(|s| s.authenticator.pin_retries()).ok();
                    Event::Unlocked { reader, passkeys, retries }
                }
                Err(error) => self.failed(reader, Operation::Unlock, error),
            }),
            Request::Lock(reader) => {
                if let Some(session) = self.sessions.get_mut(&reader) {
                    session.token = None;
                }
                None
            }
            Request::Close(reader) => {
                self.sessions.remove(&reader);
                None
            }
            Request::ChangePin(change) => {
                let PinChange { reader, current, new } = change.into_inner();
                let result = self.change_pin(&reader, current, new);
                Some(match result {
                    Ok((info, retries)) => Event::PinChanged { reader, info: Box::new(info), retries },
                    Err(error) => self.failed(reader, Operation::ChangePin, error),
                })
            }
            Request::Delete { deletion, pin } => Some(self.delete(deletion, pin)),
        }
    }

    fn open(&mut self, reader: &CString) -> Result<(AuthenticatorInfo, Option<PinRetries>), Error> {
        self.sessions.remove(reader);
        let transport = PcscTransport::connect(reader)?;
        let mut authenticator = Authenticator::new(transport)?;
        let info = authenticator.info().clone();
        let retries = if info.supports_pin() { authenticator.pin_retries().ok() } else { None };
        self.sessions.insert(reader.clone(), Session { authenticator, token: None });
        Ok((info, retries))
    }

    fn change_pin(
        &mut self,
        reader: &CString,
        current: Option<Pin>,
        new: Pin,
    ) -> Result<(AuthenticatorInfo, Option<PinRetries>), Error> {
        let session = self.session(reader)?;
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
        let reader = deletion.get().reader.clone();
        let with_pin = pin.is_some();
        let result = self.session(&reader).and_then(|session| {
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
            Ok(()) => Event::Deleted { reader, credential: deletion.into_inner().credential },
            Err(error) => {
                let refused_pin = with_pin
                    && matches!(error.status(), Some(Status::PinInvalid | Status::PinBlocked | Status::PinAuthBlocked));
                let spent_token = !with_pin && error.status() == Some(Status::PinAuthInvalid);
                if refused_pin || spent_token {
                    let session = self.sessions.get_mut(&reader);
                    let retries = session.and_then(|s| {
                        s.token = None;
                        s.authenticator.pin_retries().ok()
                    });
                    Event::DeleteNeedsPin { deletion, error: refused_pin.then_some(error), retries }
                } else {
                    self.failed(reader, Operation::Delete, error)
                }
            }
        }
    }

    fn session(&mut self, reader: &CString) -> Result<&mut Session, Error> {
        self.sessions.get_mut(reader).ok_or(Error::Transport(TransportError::Removed))
    }

    fn unlock(&mut self, reader: &CString, pin: Pin) -> Result<Passkeys, Error> {
        let session = self.session(reader)?;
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
    fn failed(&mut self, reader: CString, operation: Operation, error: Error) -> Event {
        if let Some(session) = self.sessions.get_mut(&reader) {
            session.token = None;
        }
        if let Error::Transport(TransportError::Removed | TransportError::NotFido) = error {
            self.sessions.remove(&reader);
        }
        if let Error::Transport(TransportError::ServiceUnavailable) = error {
            self.sessions.clear();
        }
        // After a PIN failure, read the counter again: it is what the
        // interface must show before the next attempt.
        let retries = match (operation, error.status()) {
            (Operation::Unlock | Operation::ChangePin, Some(_)) => {
                self.sessions.get_mut(&reader).and_then(|s| s.authenticator.pin_retries().ok())
            }
            _ => None,
        };
        log::debug!("{operation:?} failed: {error}");
        Event::Failed { reader, operation, error, retries }
    }
}
