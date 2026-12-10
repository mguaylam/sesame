# Sésame

Sésame is a GNOME app for managing FIDO2 security keys: see what a key
supports, set or change its PIN, choose whether it asks for the PIN every
time, and review or delete the passkeys it stores.
It talks to USB keys over HID and to cards over PC/SC, so it also works with
Java Cards running [FIDO2Applet](https://github.com/BryanJacobs/FIDO2Applet)
in an ordinary smart card reader.

On cards, it also changes the PINs of the OpenPGP application (user and admin
PIN, as used by GnuPG) and of the PIV application (PIN and PUK), unblocks
the user PIN or the PIV PIN, and sets whether OpenPGP signatures need the
PIN each time.

Every write to a key asks for confirmation, the PIN is never stored, and the
app cannot reset a key.

## Security

- A write (setting, changing or unblocking a PIN, deleting a passkey) reaches the card
  only after a confirmation dialog: the worker accepts writes wrapped in a
  `Confirmed` value that only that dialog can build.
- The attempts left are read and shown before every PIN entry, and a PIN is
  sent once per click, never retried by the app.
- PINs, shared secrets and PIN tokens live in buffers that are wiped when
  dropped and hidden from `Debug`. PIN tokens stay on the worker thread and
  are dropped when the passkeys page closes, when the card goes away and when
  the window closes. Logs carry command names, status codes and lengths only.
- `sesame-ctap2` has no `authenticatorReset`. Of `authenticatorConfig` it
  only has the alwaysUv toggle, which it sends only when the current value
  differs from the one asked for, and checks afterwards.
- Switching a setting (alwaysUv, the OpenPGP signature PIN policy) asks for
  confirmation first, then for the PIN that the card requires.
- `sesame-iso7816` checks a new OpenPGP or PIV secret before sending it,
  asks the card to forget a validated PIN after every operation, and refuses
  OpenPGP cards that derive PINs with a KDF rather than send them wrong.

FIDO2Applet invalidates the PIN token after every write, so deleting a second
passkey asks for the PIN again. Reading the OpenPGP or PIV counters selects
another applet, which also ends the FIDO2 PIN token.

PIV has no standard way to read the PUK counter: Sésame says so instead of
showing a number, and reports the count the card gives after a wrong PUK.

## Layout

| Path | What |
|---|---|
| `ctap2/` | `sesame-ctap2`, a small synchronous CTAP 2.1 client with no GTK dependency |
| `iso7816/` | `sesame-iso7816`, OpenPGP and PIV PIN management over APDUs |
| `src/` | the application (gtk4-rs, libadwaita) |
| `data/` | Blueprint UI, icons, desktop entry, metainfo, GSettings schema |
| `po/` | translations |

## Building

Sésame is built as a Flatpak against the GNOME 51 runtime. Dependencies are
vendored so that the build runs offline:

```sh
cargo vendor          # once, and after any dependency change
flatpak-builder --user --install --force-clean _flatpak io.github.mguaylam.Sesame.json
flatpak run io.github.mguaylam.Sesame
```

The Flatpak gets `--socket=pcsc` for cards and `--device=all` for USB keys:
Flatpak has no narrower permission that covers `/dev/hidraw*`. It has no
network access. Cards need `pcscd` on the host. The build runs the tests and validates the desktop entry,
metainfo and schema.

### Working on the code without rebuilding the Flatpak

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

`cargo run -p sesame-ctap2 --example probe` (same environment) lists the
readers and prints what each FIDO card reports, including the attempts left.
It never asks for a PIN and never writes.

The CTAP2 tests run against an in-memory authenticator written from the
specification: it checks every MAC, counts wrong PINs like a real key and
records each request, so no card is needed.

## License

GPL-3.0-or-later. See [COPYING](COPYING).
