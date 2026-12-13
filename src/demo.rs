// SPDX-License-Identifier: GPL-3.0-or-later

//! A demo mode with made-up keys, for screenshots and for trying Sésame
//! without a security key. `SESAME_DEMO=1` turns it on.
//!
//! In demo mode, Sésame neither watches nor opens any reader or USB key:
//! every request goes to the in-memory authenticator and applications of
//! the tests. Their PINs are 123456 (FIDO2, OpenPGP user, PIV) and
//! 12345678 (OpenPGP admin, PIV PUK). The card's admin keys are
//! 404142…4F (ENC), 505152…5F (MAC) and 606162…6F (DEK), with SCP03.

use std::ffi::CString;
use std::path::PathBuf;

use ctap2::{Transport, TransportError};
use ctap2::hid::HidDevice;
use ctap2::pcsc::{CardPresence, Reader};
use ctap2::testing::FakeAuthenticator;
use globalplatform::info::ISD_AID;
use globalplatform::testing::{FakeEntry, FakeIsd};
use iso7816::testing::FakeCard;
use iso7816::{Card, Response};

use crate::device::DeviceId;

const READER: &str = "Demo Reader 00 00";
const BLANK_READER: &str = "Demo Reader 01 00";
const USB_KEY: &str = "/demo/usb-key";

/// Whether `SESAME_DEMO=1` asks for the demo mode.
pub fn enabled() -> bool {
    std::env::var_os("SESAME_DEMO").is_some_and(|value| value == "1")
}

/// A reader holding a Java Card with FIDO2, OpenPGP and PIV, and one
/// holding a blank Java Card.
pub fn readers() -> Vec<Reader> {
    [READER, BLANK_READER]
        .into_iter()
        .map(|name| Reader {
            name: CString::new(name).expect("no NUL in the reader name"),
            card: Some(CardPresence {
                atr: vec![0x3b, 0x80, 0x80, 0x01, 0x01],
                contactless: false,
                exclusive: false,
            }),
        })
        .collect()
}

fn is_blank(device_id: &DeviceId) -> bool {
    matches!(device_id, DeviceId::Pcsc(name) if name.as_bytes() == BLANK_READER.as_bytes())
}

/// A USB key with FIDO2 alone.
pub fn hid_devices() -> Vec<HidDevice> {
    vec![HidDevice {
        path: PathBuf::from(USB_KEY),
        name: "Demo Security Key".to_owned(),
        vendor_id: 0x1209,
        product_id: 0x0001,
        emulated: false,
    }]
}

/// The FIDO2 side of a demo key. The blank card has none.
pub fn authenticator(device_id: &DeviceId) -> Result<Box<dyn Transport + Send>, TransportError> {
    if is_blank(device_id) {
        return Err(TransportError::NotFido);
    }
    let mut key = FakeAuthenticator::demo();
    if let DeviceId::Hid(_) = device_id {
        // The USB key leaves the PIN to be asked only when needed, and
        // holds one passkey.
        key.always_uv = Some(false);
        key.parties.truncate(1);
    }
    Ok(Box::new(key))
}

/// The OpenPGP, PIV and GlobalPlatform side of a demo key: only the card
/// has them.
pub fn card(device_id: &DeviceId) -> Option<DemoCard> {
    match device_id {
        DeviceId::Pcsc(_) if is_blank(device_id) => Some(DemoCard::blank()),
        DeviceId::Pcsc(_) => Some(DemoCard::new()),
        DeviceId::Hid(_) => None,
    }
}

/// A Java Card with OpenPGP and PIV applets and a security domain that
/// refuses everything but its production data until the admin keys are
/// given, as many cards do. A SELECT switches between them.
pub struct DemoCard {
    /// The OpenPGP and PIV applets; a blank card has none.
    apps: Option<FakeCard>,
    isd: FakeIsd,
    isd_selected: bool,
}

impl DemoCard {
    fn new() -> Self {
        let mut registry = FakeIsd::sample_registry();
        // A made-up PIV applet, so that the registry matches the
        // applications the card answers for.
        let piv_package = [0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10];
        registry.insert(3, FakeEntry::application(&[0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00], &piv_package, 0x00));
        registry.push(FakeEntry::load_file(&piv_package, (0, 9), &[]));
        let isd = FakeIsd::guarded().with_scp03(registry);
        Self { apps: Some(FakeCard::default()), isd, isd_selected: false }
    }

    /// A card with nothing but the platform: the Java Card API in ROM.
    fn blank() -> Self {
        let registry = FakeIsd::sample_registry().into_iter().filter(|e| e.scope != 0x40).filter(|e| {
            e.scope != 0x20 || e.aid.starts_with(&[0xa0, 0x00, 0x00, 0x00, 0x62])
        });
        let mut isd = FakeIsd::guarded().with_scp03(registry.collect());
        isd.unlocked_data.insert(0xff21, (globalplatform::testing::samples::card_resources_with(197_872), 0x9000));
        Self { apps: None, isd, isd_selected: false }
    }
}

impl Card for DemoCard {
    fn transmit(&mut self, apdu: &[u8]) -> iso7816::Result<Response> {
        if let [_, 0xa4, 0x04, _, rest @ ..] = apdu {
            let aid = rest.get(1..1 + usize::from(*rest.first().unwrap_or(&0))).unwrap_or_default();
            self.isd_selected = rest.len() <= 1 || aid == ISD_AID;
        }
        // GlobalPlatform's own commands always reach the security domain.
        if self.isd_selected || apdu[0] & 0x80 != 0 {
            return self.isd.transmit(apdu);
        }
        match &mut self.apps {
            Some(apps) => apps.transmit(apdu),
            None => Ok(Response { data: Default::default(), sw: 0x6a82 }),
        }
    }
}
