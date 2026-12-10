// SPDX-License-Identifier: GPL-3.0-or-later

//! Which link reaches a security key.

use std::ffi::CString;
use std::path::PathBuf;

/// A security key, by the link that reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DeviceId {
    /// A card in a PC/SC reader, by reader name.
    Pcsc(CString),
    /// A USB key, by hidraw node.
    Hid(PathBuf),
}
