//! CTAP over PC/SC, as ISO 7816-4 APDUs (CTAP 2.1, section 11.3), and a
//! monitor for readers and cards.

use std::ffi::{CStr, CString};

use pcsc::{Card, Context, Disposition, Protocols, ReaderState, Scope, ShareMode, State, Transaction};

use crate::error::Error;
use crate::transport::{Channel, Command, Transport, TransportError};

/// The FIDO applet identifier.
const FIDO_AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];

/// Status words (ISO 7816-4).
const SW_OK: u16 = 0x9000;
const SW1_MORE_DATA: u8 = 0x61;
const SW_INS_NOT_SUPPORTED: u16 = 0x6d00;
const SW_CLA_NOT_SUPPORTED: u16 = 0x6e00;

/// The largest command data field in a short APDU.
const MAX_SHORT_DATA: usize = 255;

/// An authenticator on a PC/SC card.
///
/// The card is opened in shared mode, so other applications (gpg, a
/// browser bridge) can use it between our transactions. The FIDO applet is
/// selected only when needed: every SELECT makes the applet forget its PIN
/// token state.
pub struct PcscTransport {
    card: Card,
    reader: CString,
    needs_select: bool,
}

impl PcscTransport {
    /// Connects to the card in `reader`.
    pub fn connect(reader: &CStr) -> Result<Self, TransportError> {
        // The card keeps the context alive for as long as it needs it.
        let context = Context::establish(Scope::User).map_err(map_error)?;
        let card = context
            .connect(reader, ShareMode::Shared, Protocols::ANY)
            .map_err(map_error)?;
        Ok(Self { card, reader: reader.to_owned(), needs_select: true })
    }

    /// The name of the reader holding the card.
    pub fn reader(&self) -> &CStr {
        &self.reader
    }
}

impl Transport for PcscTransport {
    fn exclusive(&mut self, work: &mut dyn FnMut(&mut dyn Channel) -> Result<(), Error>) -> Result<(), Error> {
        let Self { card, needs_select, .. } = self;
        let transaction = begin(card, needs_select)?;
        let mut channel = PcscChannel { card: &transaction, needs_select };
        let result = work(&mut channel);
        // Dropping the transaction ends it and leaves the card as it is.
        drop(transaction);
        result
    }
}

/// Starts a transaction, reconnecting once if another application reset
/// the card in the meantime.
fn begin<'c>(card: &'c mut Card, needs_select: &mut bool) -> Result<Transaction<'c>, TransportError> {
    match card.transaction2() {
        Ok(transaction) => Ok(transaction),
        Err((card, pcsc::Error::ResetCard)) => {
            log::debug!("card was reset by another application; reconnecting");
            card.reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard)
                .map_err(map_error)?;
            *needs_select = true;
            card.transaction().map_err(map_error)
        }
        Err((_, error)) => Err(map_error(error)),
    }
}

struct PcscChannel<'a> {
    card: &'a Card,
    needs_select: &'a mut bool,
}

impl Channel for PcscChannel<'_> {
    fn transact(&mut self, command: Command, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        if *self.needs_select {
            select(self.card)?;
            *self.needs_select = false;
        }
        let mut message = Vec::with_capacity(1 + payload.len());
        message.push(command.byte());
        message.extend_from_slice(payload);

        log::debug!("sending {command} ({} bytes)", message.len());
        match send_ctap(self.card, &message) {
            // Another application selected a different applet: select ours
            // again and repeat. This is a transport retry, never a PIN retry,
            // and the PIN token state is already gone at this point.
            Err(TransportError::StatusWord(SW_INS_NOT_SUPPORTED | SW_CLA_NOT_SUPPORTED)) => {
                log::debug!("FIDO applet no longer selected; selecting it again");
                select(self.card)?;
                send_ctap(self.card, &message)
            }
            other => other,
        }
    }
}

/// Selects the FIDO applet.
fn select(card: &Card) -> Result<(), TransportError> {
    let mut apdu = vec![0x00, 0xa4, 0x04, 0x00, FIDO_AID.len() as u8];
    apdu.extend_from_slice(&FIDO_AID);
    apdu.push(0x00);
    let (data, sw) = transmit_full(card, &apdu)?;
    match sw {
        SW_OK if data == b"FIDO_2_0" || data == b"U2F_V2" => Ok(()),
        SW_OK | 0x6a82 => Err(TransportError::NotFido),
        other => Err(TransportError::StatusWord(other)),
    }
}

/// Sends a CTAP message as NFCCTAP_MSG, chaining it over several APDUs if
/// needed, and returns the response data.
fn send_ctap(card: &Card, message: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut chunks = message.chunks(MAX_SHORT_DATA).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        // CLA 0x80, with the chaining bit (0x10) on all but the last APDU.
        let cla = if last { 0x80 } else { 0x90 };
        let mut apdu = vec![cla, 0x10, 0x00, 0x00, chunk.len() as u8];
        apdu.extend_from_slice(chunk);
        if last {
            apdu.push(0x00);
            let (data, sw) = transmit_full(card, &apdu)?;
            return if sw == SW_OK { Ok(data) } else { Err(TransportError::StatusWord(sw)) };
        }
        let (_, sw) = transmit(card, &apdu)?;
        if sw != SW_OK {
            return Err(TransportError::StatusWord(sw));
        }
    }
    unreachable!("a CTAP message has at least its command byte")
}

/// Transmits an APDU and collects the whole response, following
/// `61xx` with GET RESPONSE.
fn transmit_full(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u16), TransportError> {
    let (mut data, mut sw) = transmit(card, apdu)?;
    while (sw >> 8) as u8 == SW1_MORE_DATA {
        let (more, next) = transmit(card, &[0x00, 0xc0, 0x00, 0x00, sw as u8])?;
        data.extend_from_slice(&more);
        sw = next;
    }
    Ok((data, sw))
}

/// Transmits one APDU and splits the response into data and status word.
fn transmit(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u16), TransportError> {
    let mut buffer = [0u8; pcsc::MAX_BUFFER_SIZE];
    let response = card.transmit(apdu, &mut buffer).map_err(map_error)?;
    let (data, sw) = response.split_last_chunk::<2>().ok_or(TransportError::Malformed)?;
    let (data, sw) = (data.to_vec(), u16::from_be_bytes(*sw));
    // The response may hold PIN protocol material; do not leave it on the
    // stack.
    buffer.fill(0);
    Ok((data, sw))
}

fn map_error(error: pcsc::Error) -> TransportError {
    match error {
        pcsc::Error::NoSmartcard
        | pcsc::Error::RemovedCard
        | pcsc::Error::ResetCard
        | pcsc::Error::UnknownReader
        | pcsc::Error::ReaderUnavailable
        | pcsc::Error::NoReadersAvailable => TransportError::Removed,
        pcsc::Error::SharingViolation => TransportError::Busy,
        pcsc::Error::NoService | pcsc::Error::ServiceStopped => TransportError::ServiceUnavailable,
        other => TransportError::Other(other.to_string()),
    }
}

/// A reader and what it holds, as seen by the [`Monitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    /// The PC/SC reader name.
    pub name: CString,
    /// The card in the reader, if any.
    pub card: Option<CardPresence>,
}

/// A card in a reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPresence {
    /// The answer to reset.
    pub atr: Vec<u8>,
    /// Whether the ATR has the PC/SC contactless form.
    pub contactless: bool,
    /// Whether another application holds the card exclusively.
    pub exclusive: bool,
}

/// Watches readers and cards come and go.
pub struct Monitor {
    context: Context,
    states: Vec<ReaderState>,
}

/// Interrupts a [`Monitor::wait`] from another thread.
#[derive(Clone)]
pub struct MonitorCanceller(Context);

impl MonitorCanceller {
    /// Makes the pending or next `wait` return `Ok(false)`.
    pub fn cancel(&self) {
        let _ = self.0.cancel();
    }
}

impl Monitor {
    /// Connects to the smart card service.
    pub fn new() -> Result<Self, TransportError> {
        let context = Context::establish(Scope::User).map_err(map_error)?;
        let states = vec![ReaderState::new(pcsc::PNP_NOTIFICATION(), State::UNAWARE)];
        Ok(Self { context, states })
    }

    /// A handle that can interrupt [`Monitor::wait`] from another thread.
    pub fn canceller(&self) -> MonitorCanceller {
        MonitorCanceller(self.context.clone())
    }

    /// Blocks until a reader or card changes. The first call returns at
    /// once with the current state. Returns `Ok(false)` once cancelled.
    pub fn wait(&mut self) -> Result<bool, TransportError> {
        loop {
            self.sync_reader_list()?;
            for state in &mut self.states {
                state.sync_current_state();
            }
            match self.context.get_status_change(None, &mut self.states) {
                Ok(()) => return Ok(true),
                Err(pcsc::Error::Cancelled) => return Ok(false),
                Err(pcsc::Error::Timeout) => continue,
                Err(error) => return Err(map_error(error)),
            }
        }
    }

    /// The readers and cards as of the last [`Monitor::wait`].
    pub fn readers(&self) -> Vec<Reader> {
        self.states
            .iter()
            .filter(|s| s.name() != pcsc::PNP_NOTIFICATION())
            .filter(|s| !s.event_state().intersects(State::UNKNOWN | State::IGNORE))
            .map(|s| Reader {
                name: s.name().to_owned(),
                card: s.event_state().contains(State::PRESENT).then(|| CardPresence {
                    atr: s.atr().to_vec(),
                    contactless: is_contactless_atr(s.atr()),
                    exclusive: s.event_state().contains(State::EXCLUSIVE),
                }),
            })
            .collect()
    }

    /// Adds new readers to the watch list and drops vanished ones.
    fn sync_reader_list(&mut self) -> Result<(), TransportError> {
        let names = match self.context.list_readers_owned() {
            Ok(names) => names,
            Err(pcsc::Error::NoReadersAvailable) => Vec::new(),
            Err(error) => return Err(map_error(error)),
        };
        self.states
            .retain(|s| s.name() == pcsc::PNP_NOTIFICATION() || names.iter().any(|n| n.as_c_str() == s.name()));
        for name in names {
            if !self.states.iter().any(|s| s.name() == name.as_c_str()) {
                self.states.push(ReaderState::new(name, State::UNAWARE));
            }
        }
        Ok(())
    }
}

/// Whether `atr` follows PC/SC part 3 for contactless cards (`3B 8n 80 01`).
pub fn is_contactless_atr(atr: &[u8]) -> bool {
    matches!(atr, [0x3b, t0, 0x80, 0x01, ..] if t0 & 0xf0 == 0x80)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_contactless_atrs() {
        // The J3R180 seen through the ControlVault's contactless interface.
        assert!(is_contactless_atr(&[0x3b, 0x85, 0x80, 0x01, 0x80, 0x73, 0xc8, 0x21, 0x10, 0x0e]));
        // The same card in the contact slot.
        assert!(!is_contactless_atr(&[
            0x3b, 0xd5, 0x18, 0xff, 0x81, 0x91, 0xfe, 0x1f, 0xc3, 0x80, 0x73, 0xc8, 0x21, 0x10, 0x0a
        ]));
    }
}
