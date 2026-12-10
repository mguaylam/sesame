//! Prints the PIN counters of the OpenPGP and PIV applications of the card
//! in each PC/SC reader.
//!
//! Read-only: it never sends a PIN and never writes to a card.

use std::ffi::CString;

use iso7816::{PcscCard, openpgp, piv};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = pcsc::Context::establish(pcsc::Scope::User)?;
    for reader in context.list_readers_owned()? {
        println!("{}", reader.to_string_lossy());
        let mut card = match PcscCard::connect(&CString::from(reader.as_c_str())) {
            Ok(card) => card,
            Err(error) => {
                println!("  {error}");
                continue;
            }
        };
        match card.transaction(openpgp::status) {
            Ok(status) => println!(
                "  OpenPGP {}.{} serial {}: user PIN {} tries, reset code {}, admin PIN {}, PIN {}{}",
                status.version.0,
                status.version.1,
                status.serial_number(),
                status.user.tries,
                status.reset_code.tries,
                status.admin.tries,
                if status.pin_for_each_signature { "for each signature" } else { "once per session" },
                if status.kdf { ", KDF" } else { "" }
            ),
            Err(error) => println!("  OpenPGP: {error}"),
        }
        match card.transaction(piv::status) {
            Ok(status) => println!("  PIV: PIN tries {:?}", status.pin_tries),
            Err(error) => println!("  PIV: {error}"),
        }
    }
    Ok(())
}
