//! CTAP over USB HID (CTAP 2.1, section 11.2), through Linux hidraw.
//!
//! Only the standard library is used: devices are found in sysfs by their
//! report descriptor, and reports are read and written on `/dev/hidraw*`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::transport::{Channel, Command, Transport, TransportError};

/// A FIDO device seen in sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HidDevice {
    /// The device node, such as `/dev/hidraw3`.
    pub path: PathBuf,
    /// The product name the device reports.
    pub name: String,
    /// The USB vendor ID.
    pub vendor_id: u16,
    /// The USB product ID.
    pub product_id: u16,
    /// Whether a program presents this device as USB through uhid, as
    /// fido2-hid-bridge does for a card in a PC/SC reader, rather than a
    /// USB device. Bluetooth keys, which also go through uhid, are not
    /// emulated.
    pub emulated: bool,
}

/// Lists the FIDO devices among the hidraw nodes.
///
/// A missing or unreadable sysfs entry only hides that device.
pub fn devices() -> Vec<HidDevice> {
    let Ok(entries) = fs::read_dir("/sys/class/hidraw") else {
        return Vec::new();
    };
    let mut devices: Vec<_> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let sys = entry.path();
            let descriptor = fs::read(sys.join("device/report_descriptor")).ok()?;
            if !is_fido_descriptor(&descriptor) {
                return None;
            }
            let uevent = fs::read_to_string(sys.join("device/uevent")).unwrap_or_default();
            let (vendor_id, product_id) = parse_hid_id(&uevent).unwrap_or((0, 0));
            let name = uevent
                .lines()
                .find_map(|line| line.strip_prefix("HID_NAME="))
                .unwrap_or_default()
                .to_owned();
            let sysfs = fs::canonicalize(sys.join("device")).unwrap_or_default();
            let emulated = is_emulated_usb(&sysfs, &uevent);
            Some(HidDevice { path: Path::new("/dev").join(entry.file_name()), name, vendor_id, product_id, emulated })
        })
        .collect();
    devices.sort_by(|a, b| a.path.cmp(&b.path));
    devices
}

/// Whether a HID report descriptor declares the FIDO usage page (0xF1D0)
/// with the CTAPHID usage (0x01) for its application collection.
pub fn is_fido_descriptor(descriptor: &[u8]) -> bool {
    const USAGE_PAGE: u8 = 0x04;
    const USAGE: u8 = 0x08;
    const COLLECTION: u8 = 0xa0;
    const LONG_ITEM: u8 = 0xfe;

    let mut page = None;
    let mut usage = None;
    let mut rest = descriptor;
    while let Some((&prefix, tail)) = rest.split_first() {
        if prefix == LONG_ITEM {
            // bDataSize, bLongItemTag, then the data.
            let size = usize::from(*tail.first().unwrap_or(&0));
            rest = tail.get(2 + size..).unwrap_or_default();
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => usize::from(n),
        };
        let Some(data) = tail.get(..size) else { return false };
        let value = data.iter().rev().fold(0u32, |acc, &b| acc << 8 | u32::from(b));
        match prefix & 0xfc {
            USAGE_PAGE => page = Some(value),
            USAGE => usage = Some(value),
            COLLECTION => return page == Some(0xf1d0) && usage == Some(0x01),
            _ => {}
        }
        rest = &tail[size..];
    }
    false
}

/// Reads `HID_ID=bus:vendor:product` from a uevent file.
/// Whether a HID device made through uhid claims to be on the USB bus
/// (`HID_ID=0003:…`).
fn is_emulated_usb(sysfs: &Path, uevent: &str) -> bool {
    let through_uhid = sysfs.to_string_lossy().contains("/devices/virtual/misc/uhid/");
    let usb_bus = uevent.lines().any(|line| line.starts_with("HID_ID=0003:"));
    through_uhid && usb_bus
}

fn parse_hid_id(uevent: &str) -> Option<(u16, u16)> {
    let id = uevent.lines().find_map(|line| line.strip_prefix("HID_ID="))?;
    let mut parts = id.split(':').skip(1).map(|part| u32::from_str_radix(part, 16).ok());
    let vendor = u16::try_from(parts.next()??).ok()?;
    let product = u16::try_from(parts.next()??).ok()?;
    Some((vendor, product))
}

/// CTAPHID constants.
const REPORT_SIZE: usize = 64;
const INIT_DATA: usize = REPORT_SIZE - 7;
const CONT_DATA: usize = REPORT_SIZE - 5;
const BROADCAST_CID: [u8; 4] = [0xff; 4];
const CMD_INIT: u8 = 0x86;
const CMD_CBOR: u8 = 0x90;
const CMD_KEEPALIVE: u8 = 0xbb;
const CMD_ERROR: u8 = 0xbf;
const CAPABILITY_CBOR: u8 = 0x04;
const ERR_CHANNEL_BUSY: u8 = 0x06;
/// `O_NONBLOCK` on Linux (the same on every architecture Sésame targets).
const O_NONBLOCK: i32 = 0o4000;
/// How long to wait for a report before giving up, unless the device
/// keeps sending keepalives.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);
const ENODEV: i32 = 19;

/// An authenticator on a hidraw node.
pub struct HidTransport {
    file: File,
    cid: [u8; 4],
    path: PathBuf,
}

impl HidTransport {
    /// Opens the device and allocates a CTAPHID channel on it.
    pub fn open(path: &Path) -> Result<Self, TransportError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)
            .map_err(map_io_error)?;
        let mut transport = Self { file, cid: BROADCAST_CID, path: path.to_owned() };

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| TransportError::Other("no random numbers".into()))?;
        transport.send(CMD_INIT, &nonce)?;
        let reply = transport.receive(CMD_INIT, |reply| reply.get(..8) == Some(&nonce[..]))?;
        // nonce (8), channel ID (4), protocol and device versions (4),
        // capability flags (1).
        let reply = reply.get(..17).ok_or(TransportError::Malformed)?;
        if reply[16] & CAPABILITY_CBOR == 0 {
            return Err(TransportError::NotFido);
        }
        transport.cid = [reply[8], reply[9], reply[10], reply[11]];
        Ok(transport)
    }

    /// The device node.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn send(&mut self, command: u8, data: &[u8]) -> Result<(), TransportError> {
        let length = u16::try_from(data.len()).map_err(|_| TransportError::Malformed)?;
        let mut report = [0u8; 1 + REPORT_SIZE];
        // Byte 0 is the report ID, always 0 for FIDO devices.
        report[1..5].copy_from_slice(&self.cid);
        report[5] = command;
        report[6..8].copy_from_slice(&length.to_be_bytes());
        let (first, mut rest) = data.split_at(data.len().min(INIT_DATA));
        report[8..8 + first.len()].copy_from_slice(first);
        self.write_report(&report)?;

        for sequence in 0u8.. {
            if rest.is_empty() {
                break;
            }
            if sequence > 0x7f {
                return Err(TransportError::Malformed);
            }
            let (chunk, tail) = rest.split_at(rest.len().min(CONT_DATA));
            let mut report = [0u8; 1 + REPORT_SIZE];
            report[1..5].copy_from_slice(&self.cid);
            report[5] = sequence;
            report[6..6 + chunk.len()].copy_from_slice(chunk);
            self.write_report(&report)?;
            rest = tail;
        }
        Ok(())
    }

    /// Reads the reply to `command` on our channel. `accept` lets INIT
    /// replies on the broadcast channel be matched by their nonce.
    fn receive(&mut self, command: u8, accept: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>, TransportError> {
        loop {
            let report = self.read_report()?;
            if report[..4] != self.cid || report[4] & 0x80 == 0 {
                continue;
            }
            let length = usize::from(u16::from_be_bytes([report[5], report[6]]));
            match report[4] {
                CMD_KEEPALIVE => continue,
                CMD_ERROR => {
                    return Err(match report[7] {
                        ERR_CHANNEL_BUSY => TransportError::Busy,
                        code => TransportError::Other(format!("CTAPHID error {code:#04x}")),
                    });
                }
                cmd if cmd != command => continue,
                _ => {}
            }
            let mut data = report[7..7 + length.min(INIT_DATA)].to_vec();
            let mut sequence = 0u8;
            while data.len() < length {
                let report = self.read_report()?;
                if report[..4] != self.cid {
                    continue;
                }
                if report[4] != sequence {
                    return Err(TransportError::Malformed);
                }
                let take = (length - data.len()).min(CONT_DATA);
                data.extend_from_slice(&report[5..5 + take]);
                sequence += 1;
            }
            if accept(&data) {
                return Ok(data);
            }
        }
    }

    fn write_report(&mut self, report: &[u8; 1 + REPORT_SIZE]) -> Result<(), TransportError> {
        let deadline = Instant::now() + REPORT_TIMEOUT;
        loop {
            match self.file.write(report) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(map_io_error(error)),
            }
        }
    }

    fn read_report(&mut self) -> Result<[u8; REPORT_SIZE], TransportError> {
        let deadline = Instant::now() + REPORT_TIMEOUT;
        let mut report = [0u8; REPORT_SIZE];
        loop {
            match self.file.read(&mut report) {
                Ok(REPORT_SIZE) => return Ok(report),
                Ok(_) => return Err(TransportError::Malformed),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(TransportError::Other("the security key stopped answering".into()));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(map_io_error(error)),
            }
        }
    }
}

impl Transport for HidTransport {
    fn exclusive(&mut self, work: &mut dyn FnMut(&mut dyn Channel) -> Result<(), Error>) -> Result<(), Error> {
        // The CTAPHID channel is ours alone; the authenticator answers other
        // applications' channels with CHANNEL_BUSY while it works for us.
        work(self)
    }
}

impl Channel for HidTransport {
    fn transact(&mut self, command: Command, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut message = Vec::with_capacity(1 + payload.len());
        message.push(command.byte());
        message.extend_from_slice(payload);
        log::debug!("sending {command} over HID ({} bytes)", message.len());
        self.send(CMD_CBOR, &message)?;
        self.receive(CMD_CBOR, |_| true)
    }
}

fn map_io_error(error: io::Error) -> TransportError {
    match (error.kind(), error.raw_os_error()) {
        (io::ErrorKind::NotFound, _) | (_, Some(ENODEV)) => TransportError::Removed,
        (io::ErrorKind::PermissionDenied, _) => {
            TransportError::Other("no permission to open the security key".into())
        }
        _ => TransportError::Other(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_emulated_usb_from_usb_and_bluetooth() {
        let uhid = Path::new("/sys/devices/virtual/misc/uhid/0003:9999:9999.001E");
        let usb = Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb3/3-2/3-2:1.0/0003:1050:0407.0007");
        let ble = Path::new("/sys/devices/virtual/misc/uhid/0005:046D:B031.001C");
        assert!(is_emulated_usb(uhid, "HID_ID=0003:00009999:00009999\n"));
        assert!(!is_emulated_usb(usb, "HID_ID=0003:00001050:00000407\n"));
        assert!(!is_emulated_usb(ble, "HID_ID=0005:0000046D:0000B031\n"));
    }

    #[test]
    fn recognizes_fido_descriptors() {
        // The start of a typical FIDO descriptor: usage page 0xF1D0,
        // usage 0x01, application collection.
        assert!(is_fido_descriptor(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20]));
        // A mouse: generic desktop page, usage 0x02.
        assert!(!is_fido_descriptor(&[0x05, 0x01, 0x09, 0x02, 0xa1, 0x01]));
        // A vendor page.
        assert!(!is_fido_descriptor(&[0x06, 0xda, 0xff, 0x09, 0x01, 0xa1, 0x01]));
        // Truncated input is not a match and does not panic.
        assert!(!is_fido_descriptor(&[0x06, 0xd0]));
        assert!(!is_fido_descriptor(&[0xfe, 0x40]));
    }

    #[test]
    fn parses_hid_ids() {
        let uevent = "DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey\n";
        assert_eq!(parse_hid_id(uevent), Some((0x1050, 0x0407)));
        assert_eq!(parse_hid_id("HID_NAME=x\n"), None);
    }
}
