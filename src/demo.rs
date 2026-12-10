// SPDX-License-Identifier: GPL-3.0-or-later

//! A demo mode with made-up keys, for screenshots and for trying Sésame
//! without a security key. `SESAME_DEMO=1` turns it on.
//!
//! In demo mode, Sésame neither watches nor opens any reader or USB key:
//! every request goes to the in-memory authenticator and applications of
//! the tests. Their PINs are 123456 (FIDO2, OpenPGP user, PIV) and
//! 12345678 (OpenPGP admin, PIV PUK).

use std::ffi::CString;
use std::path::PathBuf;

use ctap2::Transport;
use ctap2::hid::HidDevice;
use ctap2::pcsc::{CardPresence, Reader};
use ctap2::testing::FakeAuthenticator;
use iso7816::testing::FakeCard;

use crate::device::DeviceId;

const READER: &str = "Demo Reader 00 00";
const USB_KEY: &str = "/demo/usb-key";

/// Whether `SESAME_DEMO=1` asks for the demo mode.
pub fn enabled() -> bool {
    std::env::var_os("SESAME_DEMO").is_some_and(|value| value == "1")
}

/// A reader holding a Java Card with FIDO2, OpenPGP and PIV.
pub fn readers() -> Vec<Reader> {
    vec![Reader {
        name: CString::new(READER).expect("no NUL in the reader name"),
        card: Some(CardPresence {
            atr: vec![0x3b, 0x80, 0x80, 0x01, 0x01],
            contactless: false,
            exclusive: false,
        }),
    }]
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

/// The FIDO2 side of a demo key.
pub fn authenticator(device_id: &DeviceId) -> Box<dyn Transport + Send> {
    let mut key = FakeAuthenticator::demo();
    if let DeviceId::Hid(_) = device_id {
        // The USB key leaves the PIN to be asked only when needed, and
        // holds one passkey.
        key.always_uv = Some(false);
        key.parties.truncate(1);
    }
    Box::new(key)
}

/// The OpenPGP and PIV side of a demo key: only the card has them.
pub fn card(device_id: &DeviceId) -> Option<FakeCard> {
    match device_id {
        DeviceId::Pcsc(_) => Some(FakeCard::default()),
        DeviceId::Hid(_) => None,
    }
}
