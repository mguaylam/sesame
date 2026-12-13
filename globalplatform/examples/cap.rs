// SPDX-License-Identifier: GPL-3.0-or-later

//! Prints what a CAP file holds and the SHA-256 of its load file, which
//! Sésame recognizes packages by. Reads files only; no card is involved.
//!
//! ```sh
//! cargo run -p sesame-globalplatform --example cap -- FIDO2.cap
//! ```

use globalplatform::CapFile;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn main() {
    for path in std::env::args().skip(1) {
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("{path}: {error}");
                continue;
            }
        };
        match CapFile::parse(&bytes) {
            Ok(cap) => {
                println!("{path}");
                println!("  format     {}.{}", cap.format.0, cap.format.1);
                let (major, minor) = cap.package.version;
                println!("  package    {} {major}.{minor} {}", hex(&cap.package.aid), cap.name.as_deref().unwrap_or(""));
                for applet in &cap.applets {
                    println!("  applet     {}", hex(applet));
                }
                for import in &cap.imports {
                    println!("  imports    {} {}.{}", hex(&import.aid), import.version.0, import.version.1);
                }
                println!("  load file  {} bytes", cap.load_file().len());
                println!("  load hash  {}", hex(&cap.load_hash()).to_lowercase());
            }
            Err(error) => eprintln!("{path}: {error}"),
        }
    }
}
