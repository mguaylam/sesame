//! Lists PC/SC readers and, for each card with a FIDO applet, prints what
//! getInfo says and how many PIN attempts are left.
//!
//! Read-only: it never asks for a PIN and never writes to a card.

use ctap2::hid::{self, HidTransport};
use ctap2::pcsc::{Monitor, PcscTransport};
use ctap2::{Authenticator, Transport};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for device in hid::devices() {
        println!(
            "{} {:04x}:{:04x} {}{}",
            device.path.display(),
            device.vendor_id,
            device.product_id,
            device.name,
            if device.emulated { " (emulated USB)" } else { "" }
        );
        match HidTransport::open(&device.path)
            .map_err(ctap2::Error::from)
            .and_then(Authenticator::new)
        {
            Ok(authenticator) => describe(authenticator),
            Err(error) => println!("  {error}"),
        }
    }

    let mut monitor = Monitor::new()?;
    monitor.wait()?;
    let readers = monitor.readers();
    if readers.is_empty() {
        println!("No readers.");
    }
    for reader in readers {
        println!("{}", reader.name.to_string_lossy());
        let Some(card) = reader.card else {
            println!("  no card");
            continue;
        };
        let atr: String = card.atr.iter().map(|b| format!("{b:02X}")).collect();
        println!("  ATR {atr}{}", if card.contactless { " (contactless)" } else { "" });

        let authenticator = PcscTransport::connect(&reader.name)
            .map_err(ctap2::Error::from)
            .and_then(Authenticator::new);
        let authenticator = match authenticator {
            Ok(authenticator) => authenticator,
            Err(error) => {
                println!("  {error}");
                continue;
            }
        };
        describe(authenticator);
    }
    Ok(())
}

fn describe<T: Transport>(mut authenticator: Authenticator<T>) {
    {
        let info = authenticator.info().clone();
        println!("  versions      {}", info.versions.join(", "));
        println!("  extensions    {}", info.extensions.join(", "));
        println!("  AAGUID        {}", info.aaguid);
        let options: Vec<_> = info.options.iter().map(|(k, v)| format!("{k}={v}")).collect();
        println!("  options       {}", options.join(", "));
        println!("  PIN protocols {:?}", info.pin_uv_auth_protocols);
        println!("  algorithms    {:?}", info.algorithms);
        println!("  max message   {:?}", info.max_msg_size);
        println!("  min PIN       {}", info.min_pin_length());
        println!("  firmware      {:?}", info.firmware_version);
        println!("  remaining     {:?}", info.remaining_discoverable_credentials);
        if info.supports_pin() {
            match authenticator.pin_retries() {
                Ok(retries) => println!(
                    "  PIN retries   {}{}",
                    retries.retries,
                    if retries.power_cycle_required { " (power cycle required)" } else { "" }
                ),
                Err(error) => println!("  PIN retries   {error}"),
            }
        }
    }
}
