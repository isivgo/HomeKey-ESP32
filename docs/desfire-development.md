# External NFC credentials — 1.0.0-rc.1

## Release candidate: consolidation and physical acceptance

Read the [Spanish migration and acceptance guide](1.0.0-rc.1-installation.md).
The RC preserves the original 4 MiB flash map and schema-2 access. OTA now
requires active HTTPS, a strong web password, exact destination size limits,
and bounded receipt. The HA recovery package checks the OTA pause. Metadata
and matching binaries are verified by CI; no physical migration or stable
release is implied. The legacy HomeKey and four-byte UID path are unchanged.

## 0.9.7: Home Assistant-controlled access with one-time verification

Schema 2 MQTT events are notifications only. The reader issues a random
one-time identifier for each published result, held for at most five seconds
in RAM. HA must redeem it over authenticated HTTPS; a replay, old/forged result,
locked vault or revoked credential cannot yield a positive redemption.
The [HA access package](desfire-ha-access-package.yaml) independently authorizes
known UIDs after AES verification, with welcome/denied TFT actions and an
initially disabled, restorable permission helper. See [integration guide](desfire-ha-access.md)
for configuration, test mode, and bench checks. Schema-1 observer is obsolete
for this firmware. The automatic 0.9.5 HA recovery remains unchanged.
No actual door, HomeKey pairing, or firmware on the installed reader is changed.

## 0.9.6: native card personalization (experimental, bench only)

The PN532 can now inspect and prepare a dedicated blank DESFire EV2/EV3 from
`/desfire-admin` without a second reader. See [native preparation](desfire-native-provisioning.md)
for supported cards, private recovery, limits, and hardware test plan. The 0.9.5
automatic Home Assistant vault recovery is unchanged: no manual step at reboot.
Known and recognized DESFire cards never fall back to a generic UID-only event;
ordinary non-DESFire tags and genuine HomeKey follow their existing paths.

## 0.9.5: encrypted vault, unattended recovery and blank-card preparation

**No manual unlock on normal restarts after initial setup.** The ESP boots
with the DESFire vault locked. Home Assistant automatically sends the recovery
key through authenticated HTTPS after the reader's verified MQTT connection
is ready. The original HomeKey implementation operates independently. This is
not an unlock command for the physical door.

### Initial setup (one time)

1. Keep the existing production reader untouched until bench validation. Use the
   matching firmware OTA and web interface from the build. Do not write a factory
   image over the working reader.
2. Configure a fixed IP or reserved DHCP address and verified HTTPS in the reader.
   Use a certificate that Home Assistant trusts and whose subject/SAN matches
   the URL; keep certificate verification enabled. Configure verified MQTT TLS,
   a dedicated broker account, the exact DESFire topic ACL, and reliable time.
3. In System Settings > NFC cards, create the encrypted vault with the generated
   random 256-bit recovery key (64 hex characters; not a human password).
   Save the key separately in a password manager/offline recovery record.
4. Configure the included [Home Assistant recovery package](desfire-ha-recovery-package.yaml)
   and [example secrets](desfire-ha-recovery-secrets.example.yaml). Place the
   real values only in Home Assistant's local secrets.yaml, protect backups
   containing secrets, and do not enable REST/MQTT debug logging of credentials.
   The URL ends in /desfire/cards. Use the actual LWT topic, not a guessed MAC.
   If packages are not enabled, merge the rest_command and automation sections
   into the current Home Assistant configuration rather than replacing it.
5. The automation runs at HA startup, on the reader's MQTT online event, and
   once per minute as fallback. It reads state first, and sends the secret only
   when a vault is present, recovery is allowed, and verified MQTT is ready.
   The reader validates the key, unlocks the encrypted registry and arms MQTT.
   If HA or the trusted TLS connection is unavailable, DESFire waits safely
   until recovery becomes possible. It does not open the door itself.
6. Persistent enrollment requires the unlocked AES-256-GCM vault. Every
   registry write uses a fresh 96-bit nonce from the seeded ESP DRBG and an
   authenticated 128-bit tag. The key is wiped on vault lock, OTA or server
   shutdown and never written to flash. A normal reboot does not need an
   operator: HA supplies it again. The manual lock/MQTT disable action pauses
   automatic recovery for that boot; manually unlock/enable MQTT or reboot
   when maintenance is complete. A restored backup requires a review even
   after reboot, as described below.

### Backup, recovery and security boundaries

- Download the encrypted .dfv backup after every enrollment/revocation. It
  contains only persistent DESFire records and does not include HomeKit,
  network or MQTT configuration. Keep the latest version and its independent
  recovery key. Backups cannot be opened without the random key.
- Restore validates the authentication tag and registry format before replacing
  storage. It re-encrypts with a fresh nonce and leaves the vault locked. A
  durable review marker prevents automatic MQTT recovery even after reboot.
  Unlock, inspect the restored list, revoke obsolete credentials, then
  explicitly confirm the review. An old backup can reintroduce a previously
  revoked credential: enforce a separate HA allowlist and freshness/replay
  policy, and keep only current backup copies.
- If migrating the experimental plaintext v1 registry, the administrator must
  explicitly consent. An encrypted v2 record is committed first; then the old
  logical NVS key is removed. Old flash pages may retain plaintext and require
  rotating the card keys. v2 always takes precedence, including if corrupt.
  The user's original upstream 0.9 installation has no v1 DESFire records.
- This is protection against offline reading of the encrypted credential
  database, **not** secure boot or full flash encryption. The ESP's other
  configuration, server private key and secrets may remain on unencrypted
  flash. A physically modified/cloned reader, RAM inspection, compromised
  Home Assistant, broker or rollback are outside this protection boundary.
  Restrict the reader/network; never expose its management interface publicly.
  HA holds the recovery key and must be protected. No eFuse, flash layout,
  HomeKit credentials or OTA partition change is performed.
- While persistent credentials are locked/corrupt, the reader suppresses
  non-HomeKey ISO-DEP and seven-byte UID tags rather than allowing a secure
  credential to fall back to legacy UID handling. The existing ordinary
  four-byte tag flow and genuine HomeKey remain separate. Never allowlist
  a secure DESFire UID on a generic UID-only automation.

### Prepare a new card (0.9.5 external-reader fallback)

See [DESFire card preparation](desfire-provisioning.md) for the separate
libfreefare utility. It supports inspecting a recognized card and preparing a
dedicated empty, factory-key card with random independent PICC administrator,
application administrator and access credentials. It does not format or
delete existing applications. A private recovery journal is written before
any mutation. In 0.9.5 the access reader only verified prepared cards; native
preparation was added in 0.9.6. Actual EV3 + reader compatibility,
interrupted-write recovery, and EV2First authentication require physical
tests before deployment.



## 0.9.4: dedicated authentication results (prior milestone)

- The original HomeKey and generic NFC topic is unchanged. The new topic is
  `<MQTT client ID>/desfire/auth`; the exact topic is displayed in the NFC cards
  administration page. The client ID must be a single safe topic segment, and
  the topic must not collide with existing event or command topics.
- In 0.9.4 events were **off by default and disarmed on every reboot or OTA**. In 0.9.5 HA can automatically recover the vault and re-arm events. Enable
  explicitly from the HTTPS-authenticated NFC cards page only after applying
  broker ACLs. The reader requires validated MQTT TLS with a CA certificate,
  hostname checking, authenticated broker credentials (username/password or a
  client certificate and key), an established connection and a valid clock.
  If needed, time synchronization is started with `pool.ntp.org`; configure a
  reachable DNS/NTP network. The timestamp is a freshness aid, not proof of
  authentication by itself. Protect the broker and network/time source.
- Only normal taps of previously verified registered credentials emit access
  results. Enrollment (including a successful enrollment), unknown cards and
  other NFC types never emit a positive DESFire event. A revoked credential,
  bad tag or failed challenge can emit `authenticated: false`. Never use the
  UID alone as proof. Do not copy DESFire UIDs into the legacy NFC allowlist.
- Events use QoS 0 and retain=false. No retry/outbox after offline scans; a
  failed send requires another physical tap. The underlying MQTT send may
  block until the transport timeout; the receiver must reject stale messages.
  No local relay, HomeKit lock or hardware actions are activated by this flow.
- Example payload (all identifiers are synthetic):

  ```json
  {"schema":1,"method":"desfire_ev2","uid":"04010203040506","name":"Example","readerId":"ABCDEF123456","authenticated":true,"reason":"verified","issuedAt":1790000000,"eventId":"1790000000-1234567"}
  ```

- Keep an individually authenticated broker account for this reader and
  permit only it to publish to the exact DESFire topic; Home Assistant only
  needs read access to that topic. No wildcard publisher or anonymous access.
  Clear any previous retained value, do not allow retained authentication
  messages, protect the HA connection, and reject events with an unexpected
  reader, schema, credential or timestamp (>5 seconds old or >1 second in
  the future). QoS 0/retain=false and timestamps limit accidental delayed
  delivery; they are not an application-level replay guarantee. An eventual
  production automation must also deduplicate event IDs and enforce its own
  access policy. The bundled `desfire-ha-observer.yaml` is **observation only**;
  it cannot open the door. Do not enable door opening until real card and
  TLS/reconnect tests pass.
- This prior milestone did not write blank cards. Preparing them
  securely requires a separately reviewed application/key personalization
  mechanism, positive and negative hardware tests and a recovery plan.
  Do not test irreversible key changes on deployed cards.


## 0.9.3: verified enrollment, registry, revocation (prior milestone)

The plaintext persistence described below is historical; v0.9.5 requires the encrypted vault for new persistent credentials.

System Settings > Quick Actions > NFC cards opens a separate administration page at
`/desfire-admin`. The page is embedded in the application flash rather than
LittleFS to retain the original 128 KiB filesystem. GitHub Actions now checks
the actual LittleFS image before the full firmware build. No partition changes
or factory reflash are required. It
requires **actual HTTPS**, web authentication and a non-default password of
at least 12 characters. Requests use a non-simple same-origin header. No
credential key is returned by the API or logged. The default upstream
unencrypted firmware does not protect stored NVS keys against physical flash
extraction. Enrollment defaults to RAM-only storage; persistence requires a
separate acknowledgment. Revocation wipes the live key but cannot guarantee
erasure of older NVS flash pages. Use a protected hardware environment and
appropriately encrypted firmware before relying on permanent credentials for
production access.

A card must already have a DESFire AES application and a unique random 128-bit
key, and use its stable seven-byte UID. This version **does not create
applications or write keys to blank cards**. That is a separate provisioning
step, which requires an authorized personalization tool and safe secure
messaging. The AID field accepts three native on-wire bytes (least-significant
byte first). Stop and cancel if uncertain which application/key was configured.

1. Enable HTTPS and web authentication in the Security tab, configure a
   trusted HTTPS certificate, then reconnect over HTTPS.
2. Enter the cardholder name, native AID, key number and the unique AES key.
   Leave persistence off for bench testing.
3. Start enrollment; a 60-second, single-attempt window opens. Present the
   already personalized card. The NFC task performs mutual AES authentication
   and registers the card only on success. HomeKey is checked first.
4. The list shows the name, UID selector, persistence and verified/revoked
   state, never the AES key. Repeat a tap to see the test authentication
   result. Revoke a card to remove its live key; a tombstone prevents fallback
   to the legacy UID event. Up to 16 records, including tombstones, are
   supported. A persistent revoked record may only be replaced by a newly
   verified persistent credential for the same UID.
5. In v0.9.3 the prototype emitted **no authenticated MQTT or lock events**. In v0.9.4 MQTT events can be explicitly enabled as described above; there is still no local lock event. Do not
   add enrolled or revoked UIDs to Home Assistant's legacy UID allowlist.
   Known card selectors are consumed even on failed authentication, and
   unrelated ordinary tags continue through the original flow.

The registry uses a dedicated NVS namespace, with a bounded versioned blob,
transactional updates, duplicate-key checks and failure-closed behavior on
storage errors. No eFuse, partition layout, HomeKey credential or pairing
changes are performed. The ESP32-S3 RNG is seeded during early setup using
Espressif's documented temporary hardware entropy source, before RF/ADC
startup. The DRBG fails closed if initialization/reseed fails; it has a
4096-request per-boot limit. Physical ESP32-S3/Pn532 testing is still needed.

Host test:

```sh
c++ -std=c++17 -Wall -Wextra -Werror -I main/include \
  main/DesfireRegistry.cpp tests/desfire_registry_test.cpp -o /tmp/desfire_registry_test
/tmp/desfire_registry_test
c++ -std=c++17 -Wall -Wextra -Werror -DCONFIG_IDF_TARGET_ESP32S3=1 \
  -I tests/desfire_platform_stubs -I main/include \
  main/DesfireAuth.cpp main/DesfireRegistry.cpp main/DesfireVault.cpp main/DesfireManager.cpp \
  tests/desfire_vault_crypto_openssl.cpp \
  tests/desfire_manager_test.cpp -lcrypto -o /tmp/desfire_manager_test
/tmp/desfire_manager_test
```

The second test uses platform doubles (clock, NVS, entropy and crypto adapter)
with the actual manager and protocol engine. It is not a hardware or TLS test.

ESP-IDF RNG reference:
https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/random.html

## Prior milestones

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
- 0.9.3: administrator-only enrollment of pre-personalized cards, 60-second
  window, unique keys, revocation, opt-in persistence, and UI. Blank-card
  personalization and production-grade at-rest protection remain open.
- 0.9.4: separate authenticated NFC result topic, non-retained events, broker
  ACLs/TLS and HA observation implemented; physical integration remains to be tested.
- 0.9.5: encrypted vault, authenticated HA automatic recovery, encrypted backup, controlled migration and separate blank-card utility implemented; physical provisioning and end-to-end testing remain open.
- 0.9.6: experimental native PN532 blank-card personalization, separate inspection and confirmation, private recovery file, AES verification, encrypted registry commit; host tests implemented. Physical tests are mandatory.
- 0.9.7: one-time HTTPS redemption of schema-2 MQTT results, HA allowlist, momentary relay and TFT integration, test-mode helper and replay/freshness checks. Live HA and physical regression tests remain mandatory.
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
