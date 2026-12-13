# Contributing to Sésame

Thank you for helping. This project follows the
[GNOME Code of Conduct](https://conduct.gnome.org/).

## Reporting a problem

Open an issue with the version of Sésame, how it was installed, the key or
card and how it is connected (USB, contact reader, contactless), and what
happened. Never include a PIN, a PIN token, a serial number, or a full APDU
trace.

## Layout

| Path | What |
|---|---|
| `ctap2/` | `sesame-ctap2`, a small synchronous CTAP 2.1 client with no GTK dependency |
| `iso7816/` | `sesame-iso7816`, OpenPGP and PIV PIN management over APDUs |
| `globalplatform/` | `sesame-globalplatform`, what a Java Card's security domain reports, with no GTK dependency |
| `src/` | the application (gtk4-rs, libadwaita) |
| `data/` | Blueprint UI, icons, desktop entry, metainfo, GSettings schema |
| `po/` | translations |
| `build-aux/flatpak/` | the Flatpak manifest |

## Building

Sésame is built as a Flatpak against the GNOME 51 runtime, offline, from
vendored crates:

```sh
cargo vendor          # once, and after any dependency change
flatpak-builder --user --install --force-clean _flatpak build-aux/flatpak/io.github.mguaylam.Sesame.json
flatpak run io.github.mguaylam.Sesame
```

GNOME Builder can build and run it from the same manifest once `cargo vendor`
has run. The build runs the tests and validates the desktop entry, metainfo
and schema.

### Working without rebuilding the Flatpak

The GNOME SDK has no pcsc-lite, but the Flatpak build leaves the client
library in `_flatpak/files/lib`. Point `pcsc-sys` at it and run Cargo inside
the SDK:

```sh
flatpak run --socket=pcsc --filesystem="$PWD" --cwd="$PWD" --command=sh org.gnome.Sdk//51 -c '
  export PATH=$PATH:/usr/lib/sdk/rust-stable/bin CARGO_HOME=$PWD/.flatpak/cargo
  export PCSC_LIB_DIR=$PWD/_flatpak/files/lib LD_LIBRARY_PATH=$PWD/_flatpak/files/lib
  cargo test --workspace --target-dir .flatpak/target
  cargo clippy --workspace --all-targets --target-dir .flatpak/target'
```

In the same environment, two examples read real keys without ever asking for
a PIN or writing:

- `cargo run -p sesame-ctap2 --example probe` lists USB keys and readers and
  prints what each FIDO2 key reports, including the attempts left.
- `cargo run -p sesame-iso7816 --example status` prints the OpenPGP and PIV
  counters of each card.
- `cargo run -p sesame-globalplatform --example info` prints what the
  security domain of each card lets anyone read: production data,
  protocols, key versions and free memory, when the card gives them. It
  sends SELECT and GET DATA only, and never authenticates.
- `cargo run -p sesame-globalplatform --example cap -- FILE.cap` reads CAP
  files, without any card, and prints their package, applets, imports and
  the SHA-256 of their load file: the hash `src/catalogue.rs` recognizes
  builds by.

### Demo mode

With `SESAME_DEMO=1`, Sésame opens no reader and no USB key. It shows a
made-up card with FIDO2, OpenPGP and PIV, a blank card with nothing but its
security domain, and a made-up USB key, all held in memory by the fakes of
the tests, so every page and dialog can be tried:

```sh
flatpak run --env=SESAME_DEMO=1 io.github.mguaylam.Sesame
```

The demo PINs are `123456` (FIDO2, OpenPGP user PIN, PIV PIN) and
`12345678` (OpenPGP admin PIN, PIV PUK). Both cards take the admin keys
`404142434445464748494A4B4C4D4E4F` (ENC), `505152535455565758595A5B5C5D5E5F`
(MAC) and `606162636465666768696A6B6C6D6E6F` (DEK) over SCP03; the public
factory keys are refused, as on a card whose keys were changed. Changes
last until the key is read again.

### Screenshots

`build-aux/take-screenshots.py` takes the screenshots in
`data/screenshots` from the demo mode, after a `flatpak-builder` build in
`_flatpak`. It runs GNOME Shell headless on a private D-Bus session, so the
desktop and its settings are left alone. It needs `gnome-shell`,
`dbus-run-session` and PyGObject.

### Tests without a card

The CTAP2 tests run against an in-memory authenticator written from the
specification and FIDO2Applet's behaviour: it checks every MAC, counts wrong
PINs like a real key and records each request. The OpenPGP and PIV tests do
the same with in-memory applications that follow the specifications and
SmartPGP. The GlobalPlatform tests use an in-memory security domain, with
one profile that gives everything before authentication and one that
refuses all but its production data, as many cards do.

## Rules for changes

- Code, comments, commit messages and pull requests are in English.
- Run the tests and `cargo clippy` before opening a pull request.
- Anything that writes to a key must go through a confirmation: take a
  `confirm::Confirmed` value, which only the confirmation dialog builds.
- Never log a PIN, a PIN token, a shared secret, or the data of an APDU that
  carries one. Keep secrets in `Zeroizing` buffers.
- Never retry a PIN, and show the attempts left before every entry.
- `authenticatorReset` stays out.

## Translating

Translations live in `po/`. To add a language, add its code to `po/LINGUAS`
and create its catalog from the template:

```sh
meson setup _build
meson compile -C _build sesame-pot
msginit -i po/sesame.pot -o po/<code>.po -l <code>
```

To update one after strings change, run `meson compile -C _build
sesame-update-po`. UI strings are written in English; the French
translation is maintained with the code.
