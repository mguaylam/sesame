//! Prints what the security domain of the card in each PC/SC reader lets
//! anyone read.
//!
//! Read-only: it sends SELECT and GET DATA only. It never authenticates,
//! never asks for a key and never writes to a card.

use std::ffi::CString;

use globalplatform::info::{KeyKind, Reported};
use globalplatform::read_info;
use iso7816::PcscCard;

fn show<T>(name: &str, value: &Reported<T>, describe: impl Fn(&T) -> String) {
    match value {
        Reported::Given(value) => println!("  {name}: {}", describe(value)),
        Reported::Refused => println!("  {name}: refused before authentication"),
        Reported::NotGiven => println!("  {name}: not given"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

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
        let info = match card.transaction(read_info) {
            Ok(info) => info,
            Err(error) => {
                println!("  {error}");
                continue;
            }
        };
        println!("  security domain {}{}", hex(&info.isd), if info.locked { " (locked)" } else { "" });
        show("chip", &info.cplc, |cplc| {
            let maker = cplc.fabricator_name().map_or_else(|| format!("{:04X}", cplc.ic_fabricator), str::to_owned);
            format!("{maker} type {:04X}, OS {:04X} release {:04X}", cplc.ic_type, cplc.os_id, cplc.os_release_level)
        });
        show("recognition", &info.recognition, |r| {
            let gp = r.gp_version.as_ref().map(|v| v.iter().map(u32::to_string).collect::<Vec<_>>().join("."));
            let protocols: Vec<String> = r.protocols.iter().map(|p| format!("SCP{:02X} i={:02X}", p.scp, p.i)).collect();
            format!(
                "GlobalPlatform {}, {}, Java Card {}",
                gp.as_deref().unwrap_or("?"),
                if protocols.is_empty() { "no protocol listed".to_owned() } else { protocols.join(" ") },
                r.java_card.map_or("?".to_owned(), |v| v.to_string())
            )
        });
        show("keys", &info.keys, |keys| {
            keys.iter()
                .map(|key| {
                    let parts: Vec<String> = key
                        .components
                        .iter()
                        .map(|c| match c.kind {
                            KeyKind::Aes => format!("AES-{}", u32::from(c.length) * 8),
                            KeyKind::Des => format!("3DES ({} bytes)", c.length),
                            KeyKind::Other(code) => format!("type {code:02X}"),
                        })
                        .collect();
                    format!("{:02X}/{:02X} {}", key.version, key.id, parts.join("+"))
                })
                .collect::<Vec<_>>()
                .join(", ")
        });
        show("resources", &info.resources, |r| {
            let field = |n: Option<u32>| n.map_or("?".to_owned(), |n| n.to_string());
            format!(
                "{} applications, {} bytes persistent and {} bytes transient free",
                field(r.applications),
                field(r.free_persistent),
                field(r.free_transient)
            )
        });
    }
    Ok(())
}
