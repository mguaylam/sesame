// SPDX-License-Identifier: GPL-3.0-or-later

//! Just enough of the ZIP format to read the components of a CAP file:
//! stored and deflated entries of a single-disk archive, without
//! encryption or ZIP64. Every size is checked against the archive before
//! anything is read or inflated, and inflating stops at a limit given by
//! the caller.

use std::collections::HashMap;

use thiserror::Error;

/// Why an archive could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZipError {
    /// No end of central directory: not a ZIP archive, or a cut one.
    #[error("not a ZIP archive")]
    NotZip,
    /// A ZIP64, multi-disk or encrypted archive, or an unknown
    /// compression method.
    #[error("unsupported ZIP feature: {0}")]
    Unsupported(&'static str),
    /// An entry larger than the caller allows once inflated.
    #[error("entry {0} is too large")]
    TooLarge(String),
    /// The archive contradicts itself.
    #[error("damaged ZIP archive: {0}")]
    Damaged(&'static str),
}

const END_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const END_LENGTH: usize = 22;

/// One file of the archive, not yet inflated.
#[derive(Debug, Clone)]
pub struct Entry {
    method: u16,
    crc: u32,
    compressed: usize,
    size: usize,
    local_header: usize,
}

/// A ZIP archive in memory.
pub struct Archive<'a> {
    bytes: &'a [u8],
    entries: HashMap<String, Entry>,
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, ZipError> {
    let field = bytes.get(at..at + 2).ok_or(ZipError::Damaged("truncated"))?;
    Ok(u16::from_le_bytes([field[0], field[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, ZipError> {
    let field = bytes.get(at..at + 4).ok_or(ZipError::Damaged("truncated"))?;
    Ok(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}

impl<'a> Archive<'a> {
    /// Reads the central directory of `bytes`.
    pub fn new(bytes: &'a [u8]) -> Result<Self, ZipError> {
        let end = Self::find_end(bytes)?;
        if u16_at(bytes, end + 4)? != 0 || u16_at(bytes, end + 6)? != 0 {
            return Err(ZipError::Unsupported("several disks"));
        }
        let count = u16_at(bytes, end + 10)?;
        let directory_size = u32_at(bytes, end + 12)?;
        let directory = u32_at(bytes, end + 16)?;
        if count == 0xffff || directory == u32::MAX || directory_size == u32::MAX {
            return Err(ZipError::Unsupported("ZIP64"));
        }
        let mut at = directory as usize;
        if at.checked_add(directory_size as usize).is_none_or(|stop| stop > end) {
            return Err(ZipError::Damaged("central directory out of the archive"));
        }
        let mut entries = HashMap::new();
        for _ in 0..count {
            if u32_at(bytes, at)? != CENTRAL_SIGNATURE {
                return Err(ZipError::Damaged("bad central directory entry"));
            }
            let flags = u16_at(bytes, at + 8)?;
            let method = u16_at(bytes, at + 10)?;
            let crc = u32_at(bytes, at + 16)?;
            let compressed = u32_at(bytes, at + 20)? as usize;
            let size = u32_at(bytes, at + 24)? as usize;
            let name_length = usize::from(u16_at(bytes, at + 28)?);
            let extra_length = usize::from(u16_at(bytes, at + 30)?);
            let comment_length = usize::from(u16_at(bytes, at + 32)?);
            let local_header = u32_at(bytes, at + 42)? as usize;
            let name = bytes.get(at + 46..at + 46 + name_length).ok_or(ZipError::Damaged("truncated"))?;
            at += 46 + name_length + extra_length + comment_length;
            if flags & 0x0001 != 0 {
                return Err(ZipError::Unsupported("encryption"));
            }
            // Names that are not UTF-8 cannot be components: skip them.
            let Ok(name) = std::str::from_utf8(name) else { continue };
            if name.ends_with('/') {
                continue;
            }
            let entry = Entry { method, crc, compressed, size, local_header };
            if entries.insert(name.to_owned(), entry).is_some() {
                return Err(ZipError::Damaged("the same name twice"));
            }
        }
        Ok(Self { bytes, entries })
    }

    fn find_end(bytes: &[u8]) -> Result<usize, ZipError> {
        let last = bytes.len().checked_sub(END_LENGTH).ok_or(ZipError::NotZip)?;
        // The comment after the record is at most 65 535 bytes.
        let first = last.saturating_sub(0xffff);
        (first..=last)
            .rev()
            .find(|&at| u32_at(bytes, at) == Ok(END_SIGNATURE))
            .ok_or(ZipError::NotZip)
    }

    /// The names of the files in the archive.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// The content of the file `name`, inflated if need be, provided it
    /// is at most `limit` bytes. Its CRC is checked.
    pub fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self.entries.get(name).ok_or(ZipError::Damaged("no such entry"))?;
        if entry.size > limit {
            return Err(ZipError::TooLarge(name.to_owned()));
        }
        let at = entry.local_header;
        if u32_at(self.bytes, at)? != LOCAL_SIGNATURE {
            return Err(ZipError::Damaged("bad local header"));
        }
        let start = at + 30 + usize::from(u16_at(self.bytes, at + 26)?) + usize::from(u16_at(self.bytes, at + 28)?);
        let data = start
            .checked_add(entry.compressed)
            .and_then(|stop| self.bytes.get(start..stop))
            .ok_or(ZipError::Damaged("entry out of the archive"))?;
        let content = match entry.method {
            0 => data.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, limit).map_err(|error| {
                match error.status {
                    miniz_oxide::inflate::TINFLStatus::HasMoreOutput => ZipError::TooLarge(name.to_owned()),
                    _ => ZipError::Damaged("bad deflate data"),
                }
            })?,
            _ => return Err(ZipError::Unsupported("compression method")),
        };
        if content.len() != entry.size {
            return Err(ZipError::Damaged("wrong size"));
        }
        if crc32(&content) != entry.crc {
            return Err(ZipError::Damaged("wrong CRC"));
        }
        Ok(content)
    }
}

/// The CRC-32 of ZIP archives (IEEE 802.3, reflected).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Writes archives for the tests.
#[cfg(any(test, feature = "demo"))]
pub mod writer {
    use super::crc32;

    /// An archive of `files`, deflated if `deflate`.
    pub fn archive(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut directory = Vec::new();
        for (name, content) in files {
            let (method, data) = if deflate {
                (8u16, miniz_oxide::deflate::compress_to_vec(content, 6))
            } else {
                (0, content.to_vec())
            };
            let offset = out.len() as u32;
            let common = |out: &mut Vec<u8>| {
                out.extend_from_slice(&20u16.to_le_bytes()); // version needed
                out.extend_from_slice(&0u16.to_le_bytes()); // flags
                out.extend_from_slice(&method.to_le_bytes());
                out.extend_from_slice(&[0; 4]); // time and date
                out.extend_from_slice(&crc32(content).to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
                out.extend_from_slice(&(content.len() as u32).to_le_bytes());
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // extra
            };
            out.extend_from_slice(&super::LOCAL_SIGNATURE.to_le_bytes());
            common(&mut out);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);

            directory.extend_from_slice(&super::CENTRAL_SIGNATURE.to_le_bytes());
            directory.extend_from_slice(&20u16.to_le_bytes()); // version made by
            common(&mut directory);
            directory.extend_from_slice(&[0; 6]); // comment length, disk, internal attributes
            directory.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        out.extend_from_slice(&directory);
        out.extend_from_slice(&super::END_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_the_zip_crc() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn reads_stored_and_deflated_entries() {
        let text = b"the same words, the same words, the same words".repeat(20);
        for deflate in [false, true] {
            let bytes = writer::archive(&[("a/b.txt", &text), ("c.txt", b"short")], deflate);
            let archive = Archive::new(&bytes).unwrap();
            let mut names: Vec<_> = archive.names().collect();
            names.sort();
            assert_eq!(names, ["a/b.txt", "c.txt"]);
            assert_eq!(archive.read("a/b.txt", 4096).unwrap(), text);
            assert_eq!(archive.read("c.txt", 5).unwrap(), b"short");
        }
    }

    #[test]
    fn stops_at_the_limit() {
        let big = vec![0u8; 100_000];
        let bytes = writer::archive(&[("big", &big)], true);
        // The deflated data is tiny: the limit holds before inflating.
        assert!(bytes.len() < 1000);
        let archive = Archive::new(&bytes).unwrap();
        assert_eq!(archive.read("big", 65_536), Err(ZipError::TooLarge("big".into())));
    }

    #[test]
    fn refuses_damaged_archives() {
        assert_eq!(Archive::new(b"").err(), Some(ZipError::NotZip));
        assert_eq!(Archive::new(&[0x50; 200]).err(), Some(ZipError::NotZip));

        let mut bytes = writer::archive(&[("a", b"content")], false);
        let content = bytes.windows(7).position(|w| w == b"content").unwrap();
        bytes[content] ^= 1;
        assert_eq!(Archive::new(&bytes).unwrap().read("a", 100), Err(ZipError::Damaged("wrong CRC")));

        let bytes = writer::archive(&[("a", b"content")], false);
        for cut in [1, 10, 30] {
            assert!(Archive::new(&bytes[cut..]).is_err() || Archive::new(&bytes[cut..]).unwrap().read("a", 100).is_err());
        }
        let truncated = &bytes[..bytes.len() - 1];
        assert!(Archive::new(truncated).is_err());
    }
}
