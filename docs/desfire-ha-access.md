# Home Assistant access integration — schema 2 (0.9.7 / 1.0.0-rc.1)

For the release candidate, first read the [migration guide](1.0.0-rc.1-installation.md).
The updated recovery package requires the RC firmware OTA status field.

**Do not install this on a working access reader before the physical checklist
passes.** The firmware still does not actuate any physical lock for DESFire.
The Home Assistant (HA) package is the only new DESFire opening path. The
original Apple HomeKey operation and conventional NFC topic are unchanged.

## What changed

- The dedicated `<client ID>/desfire/auth` topic now emits **schema 2**. Every
  event contains an unpredictable 128-bit `eventId`, stable UID, exact MQTT
  `readerId`, AES result, reason, and issuance timestamp. TLS certificate and
  broker credentials are required as before; events remain QoS 0, not retained,
  not queued for retransmit. Event IDs are not credential keys.
- MQTT is a notification, not authorization. The reader keeps at most **one**
  recent result in RAM, and only after the publish call succeeds. The newest
  non-HomeKey scan supersedes any unconsumed result. Enrolling, changing access
  settings, locking/revoking or starting provisioning invalidates pending
  results. There is no replay ledger on flash. Positive redemption requires an
  unlocked encrypted vault and an active persistent credential.
- HA invokes `POST /desfire/cards` with `action: claim_access`, UID, event ID
  and reader ID. Actual HTTPS and administrator auth (including the existing
  non-simple header) are required. The request returns canonical event data
  once or HTTP 409. It consumes the pending token *before* returning; loss of
  the reply means no repeat authorization. Pending tokens expire after five
  seconds on the reader's monotonic clock and disappear on reader reboot.
  A fresh physical scan is required for a new event. Unauthorized/forged,
  stale, already redeemed, superseded or mismatched events cannot be claimed.
- Unknown recognized DESFire cards with stable seven-byte UID may now publish
  a verified-by-reader **denial** result (`unknown_card`) while the vault and
  secure MQTT are available. They are never forwarded to the old UID-only
  topic. Revoked and failed AES results are also denials. If the reader,
  secure transport, vault or RNG is unavailable, the system fails closed;
  it cannot necessarily show red for packets that cannot be trusted. Random
  UID and unsupported cards are not registered by the native flow.
- HA independently checks the exact configured topic/reader, schema, UID,
  timestamp and result. It matches the authoritative HTTPS reply to the MQTT
  notification, checks freshness again just before opening, and applies its
  own explicitly configured UID → display-name authorization mapping. This
  mapping does **not** substitute for the AES authentication. A new card is
  denied until explicitly included in HA's list, even if its AES check passes.
- The package does not use a historical-access log, a retained MQTT grant,
  or an external opening command. It uses `switch.turn_on` on your chosen
  momentary relay and the existing display actions. The welcome name is from
  HA, not the MQTT payload. A successful relay service call means the opening
  command was accepted; it does not prove that the physical door is open.
  There is no door sensor in this setup. A relay already on or unavailable
  is not retriggered. A failed relay service action stops before welcome.

## One-time setup (no manual unlock after routine reboot)

1. Keep the existing 0.9.5 [recovery package](desfire-ha-recovery-package.yaml)
   and its secrets; install the matching firmware on the spare device first.
   Configure verified HTTPS and MQTT TLS, broker ACL, exact topic, and time.
   The TLS certificate must be trusted by HA and match the actual URL; do not
   set `verify_ssl: false`. Automatic vault recovery remains unchanged.
2. Add [desfire-ha-access-package.yaml](desfire-ha-access-package.yaml) as a
   Home Assistant package, for example `/homeassistant/packages/puerta_calle_desfire_acceso.yaml`.
   If packages are not enabled, add `packages: !include_dir_named packages`
   under the existing `homeassistant:` section of configuration.yaml; do not
   replace an existing homeassistant section. If using a different package
   layout, merge appropriately. Do NOT duplicate rest_command or helper IDs.
3. Merge [desfire-ha-access-secrets.example.yaml](desfire-ha-access-secrets.example.yaml)
   into the local secrets.yaml, using the exact **Topic** and **Reader ID**
   displayed in `/desfire-admin` (not necessarily the HomeKey reader ID).
   Keep the authorization mapping empty until a genuine card is registered.
   Current relay example is `switch.videoportero_puerta_door_1_relay`, as in
   the installation's earlier NFC control automation. Verify this is still the
   configured momentary relay and that it is not latched. Display services are
   `esphome.acceso_display_mostrar_homekey` (`nombre`) and
   `esphome.acceso_display_mostrar_denegado` (no arguments).
4. Check HA configuration, then reload/restart as HA requires. Only the new
   schema-2 package should consume the DESFire claim; the schema-1 observation
   automation from older development is obsolete. Do not create a second
   automation that opens directly from the raw MQTT message. The original
   `.../homekey/auth` HomeKey and ordinary NFC automations remain in place.
5. Enroll a dedicated persistent DESFire EV2/EV3 card in the reader, and back
   up the encrypted registry. Add its genuine stable UID and desired name to
   the HA mapping. Validate the package and reload/restart after updating the
   secrets mapping. Revocation in the reader invalidates unclaimed results and
   blocks future AES grants; remove the UID from HA too. Keep backups current.
6. `input_boolean.puerta_calle_desfire_apertura` is the permission switch.
   It is **off on first setup**, so even a valid card produces only one
   replaceable test notification, no relay or TFT change. Verify valid/invalid
   cards and display/relay service availability on the bench. Only after the
   checklist passes, explicitly enable it. The toggle has no `initial` and HA
   restores the previous state on normal restarts. Turn it off for maintenance.
   No repeated manual unlock is required after ordinary HA or reader restarts.

## Security boundaries and failure behavior

Reader and broker are part of the trusted local installation, and HA has
administrator HTTPS access to the reader. A compromise of HA itself, reader
firmware, certificate private key, or physical relay wiring is outside this
protection. The device is still the original unencrypted OTA layout, not secure
boot. The five-second claim is not an RF distance-bounding protocol. Real cards
must be initialized in a controlled environment and the factory DES step is
experimental. Use dedicated broker credentials and least-privilege ACLs for
normal HomeKey topics and the exact DESFire topic; the new HTTPS step prevents
raw MQTT publish access alone from granting physical entry. Do not expose the
management endpoint publicly or log request bodies/keys. No server API is a
local door-opening API. The HA package deliberately uses direct configured
service targets and checks relay readiness rather than any target selected
by an MQTT publisher.

When a result has been consumed and the HTTP reply, HA relay call, or network
fails, no retries or delayed relay actions are triggered. A person may rescan
when the system is ready. A valid tap received before a newly disabled helper is
checked again before the relay call; as with all remote systems, a command
already sent cannot be recalled. The user must verify hardware pulse timing and
manual egress independently. Normal HomeKey/safety/ordinary tag behavior is not
changed by the new helper; it only controls DESFire.

## Physical test plan (before stable deployment)

- Use a spare ESP32-S3/PN532, genuine sacrificial empty DESFire cards, verified
  HTTPS, and **test mode** first. Confirm the valid card is shown as authorized
  by HA only when its UID is in the HA list. Confirm a card denied by the reader
  never becomes authorized by adding its UID to HA alone.
- Replay the same genuine MQTT event immediately and after five seconds, send
  a fake event with a fabricated ID, mismatch UID/reader, change authenticated,
  and publish a stale/retained packet. All should be refused or ignored; no
  opening. Verify a recorded event cannot be redeemed after reader restart.
- Confirm missing/invalid HTTPS certificate, broker disconnect, disabled MQTT,
  locked/review-required vault, revoked credential and HA unavailable result in
  no DESFire opening. HA and reader should recover automatically when healthy.
- Test the actual momentary relay and TFT services independently in HA, then
  arm the helper only in a controlled setup. Scan authorized and denied cards,
  simulate relay unavailable/already on, and test that a display failure does
  not repeat relay activation. Confirm no green welcome on command failure.
- Test genuine card personalization and interrupted writes using a sacrificial
  card as described in [native preparation](desfire-native-provisioning.md).
  Retest HomeKey iPhone/Watch, ordinary NFC tag and Hikvision call/open behavior.
  Confirm OTA/update and rollback on the spare reader before deployment.

Host-side C++ tests cover nonce issuance, actual one-time redemption, expiry,
wrong UID/ID, duplicate, supersession, unknown/denied cards, publish failure,
lock/revocation and RAM-only rejection. Python simulates the actual HA package
templates and service routing without opening a door or making network calls;
it does not substitute for validation in the user's live HA installation.

HA references: [RESTful Command](https://www.home-assistant.io/integrations/rest_command/),
[Input boolean restore state](https://www.home-assistant.io/integrations/input_boolean/),
[MQTT trigger data](https://www.home-assistant.io/docs/automation/trigger-data/).
