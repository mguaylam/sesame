<div align="center">

<img src="data/icons/hicolor/scalable/apps/io.github.mguaylam.Sesame.svg" width="128" height="128" alt="">

# Sésame

Manage your security keys

[![CI](https://github.com/mguaylam/sesame/actions/workflows/ci.yml/badge.svg)](https://github.com/mguaylam/sesame/actions/workflows/ci.yml)

</div>

Sésame is a GNOME app for FIDO2 security keys and smart cards. It shows what
a key supports, sets or changes its PIN, lists and deletes the passkeys it
stores, and chooses whether it asks for the PIN every time.

It talks to USB keys over HID and to cards over PC/SC, so it also works with
Java Cards running [FIDO2Applet](https://github.com/BryanJacobs/FIDO2Applet)
in an ordinary smart card reader. On cards, it also manages the PINs of the
OpenPGP application, as used by GnuPG, and of the PIV application. With the
admin keys of a Java Card, it shows what the card holds, installs
FIDO2Applet or SmartPGP from their files, and removes applets.

![Sésame showing a smart card with FIDO2, OpenPGP and PIV](data/screenshots/main.png)

## Features

- See the versions, algorithms, extensions and room left of a FIDO2 key
- Set or change the FIDO2 PIN, always with the attempts left in sight
- List the passkeys on a key by site, and delete the ones you no longer use
- Choose whether the key asks for the PIN on every use
- Change the OpenPGP user and admin PINs, unblock the user PIN, and choose
  whether each signature needs the PIN
- Change the PIV PIN and PUK, and unblock the PIN
- With a Java Card's admin keys (SCP02 or SCP03), see its applets, packages
  and free memory, check a FIDO2Applet or SmartPGP file against the card,
  install it, remove applets, and replace the admin keys with random ones
- Follow keys and cards as they come and go, contact and contactless
- Show a card once even when a bridge such as
  [fido2-hid-bridge](https://github.com/BryanJacobs/fido2-hid-bridge) also
  presents it as a USB key

## Security

Sésame writes to a key only after you confirm, and never keeps a PIN or an
admin key. It does not reset FIDO2 keys, but it can remove an applet from a
Java Card, which erases what the applet holds: removing FIDO2Applet erases
every passkey on the card.

- Every write (a PIN, a setting, a deletion) asks for confirmation first. The
  thread that talks to cards only accepts writes wrapped in a value that the
  confirmation dialog alone can build.
- The attempts left are read and shown before every PIN entry. A PIN is sent
  once per click and never retried by the app.
- PINs, shared secrets and PIN tokens are wiped from memory once used. PIN
  tokens never leave the thread that talks to cards, and are dropped when the
  passkeys page closes, when the key goes away and when the window closes.
- Logs carry command names, status codes and lengths, never PINs, tokens or
  keys.
- The admin keys of a Java Card are typed for each visit to its applets page,
  kept in memory only while that page is open, and never saved. Each unlock
  is one attempt. The public factory keys are tried only when you ask. The
  card's cryptogram is checked before Sésame authenticates, which stops most
  wrong keys before they count as an attempt; the cryptogram does not cover
  every key, so some wrong keys still cost one.
- New admin keys are drawn at random and shown once. They replace the old
  ones only after you paste the DEK back from where you saved it, and only
  count as changed once a new secure channel opened with them; if that
  fails, Sésame says to keep both sets.
- A removal says what it erases before you confirm. Removing FIDO2, or
  anything Sésame cannot install again, such as a package that came with
  the card, needs a box ticked first. When an installation fails, Sésame
  deletes the package it was loading, and says so if the card refuses.
- Sésame never locks or terminates a card, and installs only the builds of
  applets it recognizes by the hash of their code.
- There is no `authenticatorReset`. Of `authenticatorConfig`, only the
  alwaysUv toggle is used, and only when the current value differs from the
  one asked for.

## Installing

Sésame is not on Flathub yet. Build and install it from source:

```sh
git clone https://github.com/mguaylam/sesame.git
cd sesame
cargo vendor
flatpak-builder --user --install --force-clean _flatpak build-aux/flatpak/io.github.mguaylam.Sesame.json
```

Cards need `pcscd` running on the host. The Flatpak has no network access.

## Contributing

Bug reports and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) to build Sésame, run the tests without a
card, and translate it.

Please never post a PIN, a PIN token, or a serial number in an issue.

## Code of Conduct

This project follows the [GNOME Code of Conduct](https://conduct.gnome.org/).

## License

Sésame is licensed under the GNU General Public License, version 3 or later.
See [COPYING](COPYING).
