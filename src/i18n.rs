// SPDX-License-Identifier: GPL-3.0-or-later

//! Translation through the C library's gettext.
//!
//! glibc already ships gettext, so a few declarations are all Sésame needs;
//! this avoids the gettext-rs crate, which bundles a copy of GNU gettext.

use std::ffi::{CStr, CString, c_char, c_ulong};

mod ffi {
    use super::{c_char, c_ulong};

    unsafe extern "C" {
        pub fn gettext(msgid: *const c_char) -> *mut c_char;
        pub fn ngettext(msgid: *const c_char, plural: *const c_char, n: c_ulong) -> *mut c_char;
        pub fn textdomain(domain: *const c_char) -> *mut c_char;
        pub fn bindtextdomain(domain: *const c_char, dir: *const c_char) -> *mut c_char;
        pub fn bind_textdomain_codeset(domain: *const c_char, codeset: *const c_char) -> *mut c_char;
    }
}

fn c_string(s: &str) -> CString {
    CString::new(s).expect("translatable strings contain no NUL byte")
}

/// Copies a string returned by gettext. Those point into the loaded catalog
/// or at the argument itself, which the caller still holds.
///
/// # Safety
///
/// `ptr` must be null or point to a NUL-terminated string that outlives the
/// call.
unsafe fn copy_out(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        // SAFETY: guaranteed by the caller.
        Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
    }
}

/// Selects the message catalog `domain`, installed under `localedir`.
pub fn init(domain: &str, localedir: &str) {
    let domain = c_string(domain);
    let dir = c_string(localedir);
    let utf8 = c_string("UTF-8");
    // SAFETY: all arguments are valid NUL-terminated strings; glibc copies them.
    let ok = unsafe {
        !ffi::bindtextdomain(domain.as_ptr(), dir.as_ptr()).is_null()
            && !ffi::bind_textdomain_codeset(domain.as_ptr(), utf8.as_ptr()).is_null()
            && !ffi::textdomain(domain.as_ptr()).is_null()
    };
    if !ok {
        log::warn!("Could not set up translations; the interface stays in English");
    }
}

/// Translates `msgid`.
pub fn gettext(msgid: &str) -> String {
    let id = c_string(msgid);
    // SAFETY: `id` is valid for the call, and the result points either into
    // the catalog or at `id`, which is still alive while it is copied.
    unsafe { copy_out(ffi::gettext(id.as_ptr())) }.unwrap_or_else(|| msgid.to_owned())
}

/// Translates `msgid` or its `plural` form, chosen for `n`.
#[expect(dead_code, reason = "first used by the device pages")]
pub fn ngettext(msgid: &str, plural: &str, n: u32) -> String {
    let id = c_string(msgid);
    let pl = c_string(plural);
    // SAFETY: as in `gettext`.
    unsafe { copy_out(ffi::ngettext(id.as_ptr(), pl.as_ptr(), c_ulong::from(n))) }
        .unwrap_or_else(|| if n == 1 { msgid } else { plural }.to_owned())
}

/// Translates `msgid` in `context`, for words that need disambiguation.
#[expect(dead_code, reason = "first used by the device pages")]
pub fn pgettext(context: &str, msgid: &str) -> String {
    let key = format!("{context}\u{4}{msgid}");
    let translated = gettext(&key);
    if translated == key { msgid.to_owned() } else { translated }
}
