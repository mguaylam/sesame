//! A card in a PC/SC reader.

use std::ffi::CStr;

use pcsc::{Context, Disposition, Protocols, Scope, ShareMode};
use zeroize::Zeroizing;

use crate::apdu::{Card, Response};
use crate::error::{Error, Result};

/// A card in a PC/SC reader, opened in shared mode.
pub struct PcscCard {
    card: pcsc::Card,
}

impl PcscCard {
    /// Connects to the card in `reader`.
    pub fn connect(reader: &CStr) -> Result<Self> {
        let context = Context::establish(Scope::User).map_err(map_error)?;
        let card = context
            .connect(reader, ShareMode::Shared, Protocols::ANY)
            .map_err(map_error)?;
        Ok(Self { card })
    }

    /// Runs `work` in one transaction, so that no other application talks
    /// to the card in between.
    pub fn transaction<R>(&mut self, work: impl FnOnce(&mut dyn Card) -> Result<R>) -> Result<R> {
        let transaction = match self.card.transaction2() {
            Ok(transaction) => transaction,
            Err((card, pcsc::Error::ResetCard)) => {
                card.reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard)
                    .map_err(map_error)?;
                card.transaction().map_err(map_error)?
            }
            Err((_, error)) => return Err(map_error(error)),
        };
        let mut channel = Channel(&transaction);
        let result = work(&mut channel);
        drop(transaction);
        result
    }
}

struct Channel<'a>(&'a pcsc::Card);

impl Channel<'_> {
    fn transmit_once(&self, apdu: &[u8]) -> Result<Response> {
        let mut buffer = Zeroizing::new([0u8; pcsc::MAX_BUFFER_SIZE]);
        let response = self.0.transmit(apdu, &mut buffer[..]).map_err(map_error)?;
        let (data, sw) = response.split_last_chunk::<2>().ok_or(Error::Malformed("response shorter than a status word"))?;
        Ok(Response { data: Zeroizing::new(data.to_vec()), sw: u16::from_be_bytes(*sw) })
    }
}

impl Card for Channel<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Response> {
        let mut response = self.transmit_once(apdu)?;
        // 6Cxx: wrong Le; send the same command again with the right one.
        if response.sw & 0xff00 == 0x6c00 && apdu.len() >= 5 {
            let mut again = Zeroizing::new(apdu.to_vec());
            *again.last_mut().expect("not empty") = response.sw as u8;
            response = self.transmit_once(&again)?;
        }
        // 61xx: more data waits; fetch it with GET RESPONSE.
        while response.sw & 0xff00 == 0x6100 {
            let more = self.transmit_once(&[0x00, 0xc0, 0x00, 0x00, response.sw as u8])?;
            response.data.extend_from_slice(&more.data);
            response.sw = more.sw;
        }
        Ok(response)
    }
}

fn map_error(error: pcsc::Error) -> Error {
    match error {
        pcsc::Error::NoSmartcard
        | pcsc::Error::RemovedCard
        | pcsc::Error::ResetCard
        | pcsc::Error::UnknownReader
        | pcsc::Error::ReaderUnavailable
        | pcsc::Error::NoReadersAvailable => Error::Removed,
        pcsc::Error::SharingViolation => Error::Busy,
        pcsc::Error::NoService | pcsc::Error::ServiceStopped => Error::ServiceUnavailable,
        other => Error::Other(other.to_string()),
    }
}
