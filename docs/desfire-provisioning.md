# Prepare a dedicated DESFire card (bench only)

This offline utility deliberately runs outside the live door reader. It needs one
libnfc-compatible computer-connected reader and a new DESFire card you own.
The ESP32 PN532 SPI reader in the installation does not expose a USB libnfc
interface; do not assume that it can run this tool. NXP documents EV3 backward
compatibility with EV1 and EV2, but libfreefare 0.4.0 is older than EV3. Verify
actual card recognition, AES changes and EV2First on your hardware. If any step
fails, stop; no production credential should be modified.

## macOS (Homebrew)

```sh
brew install libfreefare libnfc openssl@3 pkgconf
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
cc -std=c11 -Wall -Wextra -Werror tools/desfire-provision.c \
  -o desfire-provision $(pkg-config --cflags --libs libfreefare libnfc openssl)
./desfire-provision --inspect
```

This inspection reads the candidate UID/version without changing the card. Only
for a dedicated empty card that you personally own, use the exact inspected UID
and a NEW private recovery file in a protected, preferably encrypted local
directory (FileVault/password-manager storage). Example **synthetic UID**:

```sh
./desfire-provision --prepare 04010203040506 ./card-01-private.txt
```

The program verifies that exactly one supported card is present, that its stable
UID matches, that the factory DES master key authenticates, that no applications
exist, and asks for explicit confirmation. It generates three different random
AES-128 keys. Before any write it creates a private recovery journal (0600, no
overwrite, synced), then sets the card master and application admin keys and
creates a two-key AES application with access key 1. It checks the new keys and
permissions with library AES authentication. It never formats existing cards,
deletes applications, guesses keys, or automatically retries interrupted writes.

The journal contains sensitive **plaintext** card keys (not the ESP vault
recovery key). Store it securely offline; never commit it, share it, or send it
to a log. The ESP enrollment form receives only:
- AID in on-wire order: `014B48` (numeric AID 0x484B01).
- Key number: `1`.
- Your unique `access_key` from the recovery journal.
- Cardholder name.

Do not enter the PICC/admin keys into the door reader. Complete the separate
60-second ESP enrollment; it must authenticate EV2First successfully before
registration. Remove/re-present the card and test valid, wrong, revoked, cloned
UID, network outage and reboot scenarios with no actuator connected.

If a write is interrupted, the card may have only some new keys. Keep the
journal and card, inspect its last successful phase, and stop. Recovery is an
administrator operation with known old/new keys; do not format or blindly rerun.
The utility has no hardware validation yet and does not claim that a successful
EV1 check proves an EV3 EV2First integration.

References:
- https://www.nxp.com/products/MF3DHx3
- https://github.com/nfc-tools/libfreefare/tree/libfreefare-0.4.0
- https://formulae.brew.sh/formula/libfreefare
