# External NFC credentials — 0.9.2-desfire-dev

## 0.9.2: Ethernet static IPv4 and mutual-authentication protocol

- Ethernet uses DHCP by default, including existing NVS configurations after
  OTA. The System Settings > Hardware > Ethernet IPv4 panel and captive
  portal can enable a static address, subnet mask, gateway, and primary and
  optional secondary DNS. Server-side validation examines effective settings
  before saving. Subnet must be /1–/30 and gateway a separate host on that
  subnet. Invalid persisted settings leave DHCP in place; driver configuration
  failure attempts to restore DHCP. A syntactically valid but unreachable
  IP is not automatically detected or rolled back: reserve a free address,
  keep physical/configuration AP access, and bench-test first.
- Native AES-128 AuthenticateEV2First protocol engine and mbedTLS crypto
  adapter are added, with strict APDU/status/length checks and constant-time
  challenge comparison. It requires a deliberately provisioned nonzero
  application key and a seeded cryptographic random generator. No production
  call site, card enrollment, key storage, secure messaging, authenticated
  MQTT event or new unlock path is enabled yet. A physical DESFire EV3
  test and review of the entropy source for Ethernet-only operation are
  required before using the engine for real authentication.
- Test fixtures are independent AES-CBC computations following NXP
  AN12196 Table 19 (EV2First message construction); not an EV3 hardware test.
- Original HomeKey and legacy NFC MQTT behavior remain unchanged.
  An ordinary UID is not robust authorization and must not be used as a
  fallback for a secure credential.

Host checks:

```sh
c++ -std=c++17 -Wall -Wextra -Werror -I main/include \
  tests/ethernet_ipv4_test.cpp -o /tmp/ethernet_ipv4_test
/tmp/ethernet_ipv4_test
c++ -std=c++17 -Wall -Wextra -Werror -I main/include \
  main/DesfireAuth.cpp tests/desfire_auth_test.cpp -lcrypto -o /tmp/desfire_auth_test
/tmp/desfire_auth_test
```

Reference: NXP AN12196 https://www.nxp.com/docs/en/application-note/AN12196.pdf
(NTAG 424 DNA EV2First example); AN12752 https://www.nxp.com/docs/en/application-note/AN12752.pdf
(DESFire EV3 feature comparison).

## 0.9.1: diagnostic milestone

Original baseline: upstream v0.9, commit `1bc425ff69b6627f5669b2a0a2d7fdeafe7454fc`.

This first milestone checks whether an external card can exchange DESFire-style
APDUs with the PN532. It does NOT authenticate any credential or add a new
permission to open the lock. Never add a DESFire UID to an access allowlist based
on this test. Any existing UID-based Home Assistant behavior remains exactly
as before; audit/disable that legacy access path before deploying secure cards.

## Changes

- After unsuccessful HomeKey applet selection, and only on a PN532 with the
  ISO-DEP capability bit in SAK, attempt read-only GetVersion.
- At most three exchanges, with a requested 150 ms timeout per exchange.
- Validate response size and status before interpreting card-reported bytes.
  Restrict the first diagnostic to the common native DESFire version format.
  This is NOT a chip originality check, EV3 proof or authentication.
- Report only hardware/software version and storage code for a candidate; no
  additional serial number or production information is logged.
- Existing Apple HomeKey logic, lock manager, hardware actions, persistence,
  web UI and MQTT payloads remain unchanged. Other reader types unchanged.

References:
- NXP AN10833: https://www.nxp.com/docs/en/application-note/AN10833.pdf
- NXP AN12343: https://www.nxp.com/docs/en/application-note/AN12343.pdf

## Host-side checks

From the repository root:

```sh
c++ -std=c++17 -Wall -Wextra -Werror -I main/include \
  main/DesfireProbe.cpp tests/desfire_probe_test.cpp -o /tmp/desfire_probe_test
/tmp/desfire_probe_test
```

These synthetic tests exercise probe response parsing, classification,
transport failures and the bounded exchange flow. They do not prove physical
card compatibility or an ESP-IDF firmware build.

## Bench test before changing any access policy

Use a spare ESP32-S3 (unencrypted build for the current unencrypted device).
Keep the existing production firmware and HomeKit credentials backed up; do
not erase the working reader. Validate with the original PN532 and W5500 wiring.

1. Cold boot and establish Ethernet; verify HomeKit and MQTT reconnect.
2. Tap a previously paired iPhone and Watch; test original behavior and timing.
3. Tap the original ordinary NFC tag; verify the unchanged generic MQTT event.
4. Tap a genuine DESFire EV3 card; expect a diagnostic log beginning
   `DESFire candidate (UNVERIFIED)` (some supported variants may not match the
   initial response format). MQTT remains a generic tag event. No new access
   should be authorized.
5. Present unrelated tags, interrupt reads and hold a card in the field; verify
   the reader remains responsive and original HomeKey behavior resumes.

## Planned next milestones

- 0.9.2: protocol engine and IPv4 configuration implemented; physical-card
  compatibility and secure RNG integration remain to be verified.
- 0.9.3: administrator-only, short-lived provisioning, unique keys, revocation,
  protected persistence and UI; no default keys usable for access.
- 0.9.4: separate authenticated NFC result topic, non-retained events, broker
  ACLs/TLS and explicit HA authorization; keep original HomeKey interface.
- 0.9.5: rollback/recovery, key protection, threat and hardware testing.
- 1.0.0: stable only after verification.

No irreversible eFuse or flash encryption changes are made in this milestone.

## Development build automation

The independent workflow `.github/workflows/desfire-esp32s3.yml` runs on pushes
to `feature/desfire-v0.9`. It runs the host-side checks before building the
original web UI and unencrypted ESP32-S3 firmware using ESP-IDF v5.5.5, the
same SDK/partition layout as upstream v0.9. It does not publish releases,
move tags, or run the encrypted build. It does not modify the stable branch.

After a successful run, use its Actions artifact to obtain:
- `esp32s3.firmware.ota.bin` (application only).
- `esp32s3.firmware.factory.bin` (merged image, including partitions and UI).
- `littlefs.bin` (matching web UI partition; required for IPv4 settings).
- `BUILD.txt` and `SHA256SUMS.txt` for identification and verification.

These are experimental bench-test images. A factory image may overwrite
configuration and pairing information. Use a spare device for testing, and
do not assume that application-only OTA also updates the web UI partition.
For static IPv4 configuration, update the application first via Firmware OTA,
then upload the matching LittleFS image through the original OTA page. Do not
use the factory image for OTA. Verify pairing and MQTT after each update.

If Actions are disabled in the fork, enable them in GitHub before expecting a
run. GitHub may also require the workflow to exist on the default branch in
order to offer manual dispatch; a new push to the development branch is the
normal trigger for this workflow.
