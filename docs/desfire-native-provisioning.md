# Native PN532 card preparation — 0.9.6 experimental

Do not test this on an in-use keycard, payment card, transit card, or existing
access credential. This is a deliberately narrow commissioning profile for an
owned sacrificial blank card, on a private bench away from unintended RF
readers. DESFire factory DES is public/weak: an observer of the radio session
can potentially recover the newly injected keys. Never commission a card in
public or reuse any generated key. AES is used for normal access after setup.

## Supported profile and workflow

1. Use a separate test ESP32-S3/PN532, with verified HTTPS and administrator
   authentication, the encrypted vault unlocked and its recovery configured.
2. System Settings > NFC cards > Prepare a new card on this reader. Enter the
   person's name and confirm it is a dedicated blank card. Click Inspect.
3. Present the card and remove it when inspection completes. Inspection sends
   select, factory-key mutual DES authentication, empty application directory
   and key settings checks only. It never writes. Recognized native EV2 (HW
   version 0x12 or 0x22) and EV3 (0x33) stable seven-byte UID profiles are
   candidates, not proof of authenticity. This intentionally rejects nonempty
   applications, nonfactory key/settings and unsupported cards. GetVersion is
   unauthenticated; it is not an originality check. Other factory profiles
   (e.g. AES master key or differing settings) are not supported here.
4. Generate and download the private recovery JSON. The browser uses its
   CSPRNG for three independent AES-128 keys. Move this **plaintext** secret
   file to encrypted offline storage or a password manager before arming.
   There is no guarantee a browser completed a download: confirmation is your
   explicit acknowledgment that you saved the file. The firmware does not
   retain the PICC/application admin keys afterwards. Save the encrypted vault
   backup separately; it contains the access key only.
5. Confirm the write once. The request binds the just-inspected UID, session
   ID and independent keys; a new inspection invalidates old confirmation.
   Present the SAME card within 60 seconds. A mismatch cancels the attempt.
   Keep the card stationary until completion. The NFC task performs the whole
   operation; web requests do not directly access the reader.
6. The ESP repeats the read-only preflight, changes the card's master key
   to AES, verifies it, changes PICC permissions, creates one AES application
   (AID 0x484B01 / wire 014B48, two keys, settings 0x09), changes its factory
   access key 1 and administrator key 0, verifies the administrator and
   settings and performs EV2First mutual authentication with key 1. Only then
   does the encrypted registry commit the named card. No unlock or MQTT access
   is issued during either enrollment scan. Remove/re-present for normal use.

Read-only inspection expires in 60 s; confirmation window is 180 s; the armed
write window is 60 s. Cancel before presenting the card, or lock the vault to
clear an unexecuted session. Once the write sequence starts, it runs to success
or first error; cancel cannot undo a write. No format/delete or automatic
retries/rollback. The operator must retain the recovery file even if the device
disconnects during the write. A timeout after a command may mean it was applied
but its response was lost. Keep the card separate, do not repeat factory
initialization, and use a reviewed external recovery procedure to inspect its
actual key/app state. If fully prepared but not registered, use the existing
prepared-card enrollment with its saved `access_key` (never PICC/admin key).

The 0.9.5 automatic HA recovery package, MQTT topic, fixed IPv4 and original
HomeKey behavior are unchanged. During provisioning ISO-DEP / seven-byte scans
are consumed after the HomeKey path. Unknown recognized DESFire candidates are
now consumed rather than emitted as generic UID events; existing ordinary
four-byte tags continue to work. HA authorization must remain based on fresh
verified DESFire events rather than raw UID. Never allowlist DESFire UIDs in a
legacy UID automation.

## Protocol reference and security boundary

- NXP [AN10833](https://www.nxp.com/docs/en/application-note/AN10833.pdf) product
  identification and [AN12752](https://www.nxp.com/docs/en/application-note/AN12752.pdf)
  EV3 compatibility overview. The protocol is a narrowly scoped implementation
  cross-checked against the [libfreefare 0.4.0](https://github.com/nfc-tools/libfreefare/tree/libfreefare-0.4.0/libfreefare)
  DESFire authentication, ChangeKey, ChangeKeySettings, CreateApplication,
  CRC and chained CMAC semantics. Full NXP secure messaging documentation is
  not replaced by these public descriptions.
- Native legacy DES block follows the public [FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final)
  tables and is restricted to public factory-key commissioning. It is not a
  security mechanism for the deployed card. Global mbedTLS DES/3DES remains
  disabled; normal communication uses existing AES and TLS configuration.
- AES command CRC, session IV/CMAC, exact response lengths and final mutual
  authentication are checked. The profile intentionally rejects an unexpected
  status-only AES response except for changing the authenticated key (followed
  by reauthentication), rather than accepting unverified intermediate states.
  This strictness may reject some card firmware variants. No genuine-card
  originality check, proximity/relay resistance, secure boot, or physical
  tamper protection is claimed.
- Tests use deterministic OpenSSL card emulation and a real host implementation
  of the protocol. All state transitions, key separation, read-only inspection,
  wrong UID/session, timeout, cancellation, CMAC rejection, interruption at
  each exchange and encrypted commit are tested; the tests do **not** substitute
  for actual card signals, EEPROM writes, timing or anti-tear behavior.

## Mandatory bench checklist before any production OTA

- Verify real ESP32-S3 app fits original OTA slot and matching UI/partition.
- With a spare genuine EV2/EV3, inspect, cancel, inspect again, then provision.
- With a second blank card, verify wrong card at confirmation causes zero writes.
- Verify pre-existing applications and nonfactory keys are refused without writes.
- Verify all three resulting keys on genuine silicon, PICC/app permissions,
  persistence, revoked card rejection and ordinary tag + HomeKey regressions.
- With a sacrificial card, remove it during each write phase, verify no access
  event and check offline recovery. Do not retry blindly.
- Restart the device and HA independently, disconnect MQTT/HTTPS, verify
  automatic vault recovery only when secure transport is ready. Test replay,
  stale event and duplicate rejection in the HA authorization automation.
- Test OTA/rollback with a spare reader first; preserve working reader and
  HomeKit pairing. No release or field deployment before these checks.
