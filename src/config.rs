//! Build-time configuration.
//!
//! Meson passes these values to Cargo as environment variables; the defaults
//! match the Flatpak layout so that a plain `cargo check` works too.

const fn or(value: Option<&'static str>, default: &'static str) -> &'static str {
    match value {
        Some(value) => value,
        None => default,
    }
}

pub const APP_ID: &str = or(option_env!("SESAME_APP_ID"), "io.github.mguaylam.Sesame");
pub const VERSION: &str = or(option_env!("SESAME_VERSION"), env!("CARGO_PKG_VERSION"));
pub const GETTEXT_PACKAGE: &str = or(option_env!("SESAME_GETTEXT_PACKAGE"), "sesame");
pub const LOCALEDIR: &str = or(option_env!("SESAME_LOCALEDIR"), "/app/share/locale");
pub const RESOURCES_FILE: &str = or(
    option_env!("SESAME_RESOURCES_FILE"),
    "/app/share/sesame/resources.gresource",
);
