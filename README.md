# Sésame

Sésame is a GNOME app for managing FIDO2 security keys: see what a key
supports, set or change its PIN, and review or delete the passkeys it stores.
It talks to keys over PC/SC, so it also works with Java Cards running
[FIDO2Applet](https://github.com/BryanJacobs/FIDO2Applet) in an ordinary
smart card reader; USB HID keys are planned.

Every write to a key asks for confirmation, the PIN is never stored, and the
app cannot reset a key.

## Layout

| Path | What |
|---|---|
| `ctap2/` | `sesame-ctap2`, a small synchronous CTAP 2.1 client with no GTK dependency |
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

The Flatpak only gets `--socket=pcsc`: no network, no device access. The host
must run `pcscd`.

## License

GPL-3.0-or-later. See [COPYING](COPYING).
