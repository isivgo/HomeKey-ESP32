#include "DesfireManager.hpp"
#include "DesfireAuthMbedtls.hpp"
#include "NfcReader.hpp"

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "bootloader_random.h"
#include <algorithm>
#include <ctime>
#include <utility>

namespace desfire {
namespace {
constexpr char kTag[] = "DESFire";
constexpr int64_t kEnrollmentUs = 60LL * 1000000;
constexpr std::size_t kMaxBlobBytes = kMaxVaultPlaintext;

const char* report(RegistryResult result) {
    switch (result) {
        case RegistryResult::Ok: return nullptr;
        case RegistryResult::Invalid: return "Invalid card credential";
        case RegistryResult::Duplicate: return "Card or key is already registered; revoke first";
        case RegistryResult::Full: return "Card capacity reached (16 records)";
        case RegistryResult::NotFound: return "Card not found";
        default: return "Credential storage failed; reboot and inspect logs";
    }
}
} // namespace

Manager& Manager::instance() {
    static Manager manager;
    return manager;
}

Manager::~Manager() {
    pending_.reset();
    provision_.reset();
    wipe(vaultKey_.data(), vaultKey_.size());
    if (nvs_) nvs_close(nvs_);
    mbedtls_ctr_drbg_free(&drbg_);
}

int Manager::entropy(void* context, unsigned char* output, std::size_t length) {
    auto* self = static_cast<Manager*>(context);
    // Only during the explicitly enabled hardware entropy window at boot.
    // An automatic reseed later must fail closed rather than use weak entropy.
    if (!self || !self->seedWindow_ || !output || !length)
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    esp_fill_random(output, length);
    return 0;
}

bool Manager::initRng() {
#if defined(CONFIG_IDF_TARGET_ESP32S3)
    // Called at the start of setup(), before HomeSpan/reader/network startup.
    // Reject a changed startup path that has already initialized Wi-Fi.
    wifi_mode_t mode = WIFI_MODE_NULL;
    if (esp_wifi_get_mode(&mode) != ESP_ERR_WIFI_NOT_INIT) return false;
    mbedtls_ctr_drbg_init(&drbg_);
    const unsigned char personalization[] = "HomeKey-ESP32 DESFire v0.9.7";
    bootloader_random_enable();
    seedWindow_ = true;
    const int result = mbedtls_ctr_drbg_seed(&drbg_, entropy, this,
                                           personalization, sizeof(personalization) - 1);
    seedWindow_ = false;
    bootloader_random_disable();
    // A conservative per-boot bound. At exhaustion a reboot is required.
    mbedtls_ctr_drbg_set_reseed_interval(&drbg_, 4096);
    return result == 0;
#else
    return false;
#endif
}

void Manager::begin() {
    std::scoped_lock lock(mutex_);
    if (initialized_) return;
    initialized_ = true;
    rngReady_ = initRng();
    if (!rngReady_) ESP_LOGW(kTag, "Secure RNG unavailable; DESFire authentication disabled");
    if (nvs_open("desfire_cfg", NVS_READWRITE, &nvs_) != ESP_OK) {
        status_ = "Credential namespace unavailable";
        return;
    }
    std::size_t reviewSize = 0;
    reviewRequired_ = nvs_get_blob(nvs_, "review_v2", nullptr, &reviewSize) != ESP_ERR_NVS_NOT_FOUND;
    std::size_t size = 0;
    const auto read = nvs_get_blob(nvs_, "cards_v2", nullptr, &size);
    if (read != ESP_ERR_NVS_NOT_FOUND) {
        // Never fall back to a legacy plaintext registry if the vault is
        // corrupt, locked, or its read fails.
        vaultExists_ = true;
        if (read == ESP_OK && size >= kVaultOverhead + 2 && size <= kMaxVaultBytes) {
            vaultBlob_.resize(size);
            if (nvs_get_blob(nvs_, "cards_v2", vaultBlob_.data(), &size) != ESP_OK ||
                size != vaultBlob_.size() || !validVaultEnvelope(vaultBlob_))
                vaultBlob_.clear();
        }
        std::size_t oldSize = 0;
        legacyPresent_ = nvs_get_blob(nvs_, "cards_v1", nullptr, &oldSize) != ESP_ERR_NVS_NOT_FOUND;
        status_ = vaultBlob_.empty() ? "Vault invalid; restore a verified backup" : "Encrypted vault locked";
    } else {
        size = 0;
        const auto legacy = nvs_get_blob(nvs_, "cards_v1", nullptr, &size);
        legacyPresent_ = legacy != ESP_ERR_NVS_NOT_FOUND;
        storageReady_ = !legacyPresent_;
        status_ = legacyPresent_ ? "Legacy registry blocked; explicit migration required" :
                  !rngReady_ ? "Secure RNG unavailable; no authentication" :
                  "Ready (RAM only until vault creation)";
    }
    ESP_LOGI(kTag, "Registry: %s", status_);
}

void Manager::expireLocked(int64_t now) {
    if (access_ && (now < access_->createdUs || now - access_->createdUs >= kAccessClaimUs))
        access_.reset();
    if ((pending_ || provision_) && now >= deadline_) {
        provision_.reset();
        pending_.reset();
        deadline_ = 0;
        status_ = "Enrollment expired";
    }
}

void Manager::expire() {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
}

RegistryStatus Manager::snapshot() {
    std::scoped_lock lock(mutex_);
    const int64_t now = esp_timer_get_time();
    expireLocked(now);
    RegistryStatus out;
    out.storageReady = storageReady_;
    out.rngReady = rngReady_;
    out.mqttEnabled = mqttEnabled_;
    out.vaultExists = vaultExists_;
    out.vaultUnlocked = vaultUnlocked_;
    out.legacyPresent = legacyPresent_;
    out.autoPaused = autoPaused_;
    out.reviewRequired = reviewRequired_;
    out.pendingSeconds = (pending_ || provision_) ? static_cast<unsigned>((deadline_ - now + 999999) / 1000000) : 0;
    if (provision_) {
        out.provisionPhase = provision_->phase;
        out.provisionUid = provision_->card.uid;
        out.provisionId = provision_->id;
        out.provisionLabel = std::string(provision_->card.name());
    }
    out.status = status_;
    for (const auto& c : registry_.entries())
        out.cards.push_back({c.uid, std::string(c.name()), c.persistent, c.revoked});
    return out;
}

void Manager::setEventSink(EventSink sink) {
    std::scoped_lock lock(mutex_);
    access_.reset();
    eventSink_ = std::move(sink);
}

const char* Manager::setMqttEnabled(bool enabled) {
    std::scoped_lock lock(mutex_);
    if (enabled && (provision_ || !storageReady_ || !rngReady_ || !eventSink_ || reviewRequired_))
        return "Secure authentication unavailable";
    access_.reset();
    mqttEnabled_ = enabled;
    autoPaused_ = !enabled; // an explicit operator disable must not be undone by HA
    return nullptr;
}

void Manager::reportAccess(const Credential& credential, AccessReason reason) {
    access_.reset();
    if (!mqttEnabled_ || !eventSink_ || !rngReady_ || !storageReady_ || reviewRequired_ || pending_ || provision_) return;
    const auto now = static_cast<int64_t>(std::time(nullptr));
    if (!clockReady(now)) return;
    // Every result receives an unpredictable one-time identifier. The MQTT
    // packet alone is not an authorization; HA must redeem it over HTTPS.
    AccessEvent event{credential.uid, std::string(credential.name()), reason, {}, now};
    if (mbedtls_ctr_drbg_random(&drbg_, event.id.data(), event.id.size()) != 0 || !validKey(event.id)) {
        rngReady_ = mqttEnabled_ = false;
        status_ = "Secure RNG unavailable; result not sent";
        return;
    }
    const auto issuedUs = esp_timer_get_time();
    if (!eventSink_(event)) {
        status_ = reason == AccessReason::Verified
            ? "Card authenticated; MQTT event not sent"
            : "Card rejected; MQTT event not sent";
        return;
    }
    // Never queue a grant for reconnect or write an authorization token to flash.
    // RAM-only test cards may publish inspection events but cannot redeem them.
    if (vaultUnlocked_ && (!event.authenticated() || credential.persistent))
        access_.emplace(PendingAccess{std::move(event), issuedUs});
}

std::optional<AccessEvent> Manager::claimAccess(const AccessId& id, const CardUid& uid) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    if (!access_ || !storageReady_ || !rngReady_ || !vaultUnlocked_ || !mqttEnabled_ ||
        autoPaused_ || reviewRequired_ || pending_ || provision_) return std::nullopt;
    uint8_t difference = 0;
    for (size_t i=0;i<id.size();++i) difference |= id[i] ^ access_->event.id[i];
    if (difference || uid != access_->event.uid) return std::nullopt;
    // Re-check the active persistent record at the point of redemption. A
    // revoked/replaced/locked record must not produce an old positive result.
    if (access_->event.authenticated()) {
        const auto* credential = registry_.find(uid);
        if (!credential || credential->revoked || !credential->persistent || credential->name() != access_->event.label) {
            access_.reset(); return std::nullopt;
        }
    }
    auto result = std::move(access_->event);
    access_.reset(); // consume BEFORE returning, even if the HTTP reply is lost
    return result;
}

const char* Manager::stage(const Credential& c) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    if (!storageReady_ || !rngReady_) return "Secure credential management unavailable";
    if (pending_ || provision_) return "Enrollment already pending; cancel or wait for expiry";
    if (c.persistent && !vaultUnlocked_) return "Unlock or create encrypted vault first";
    if (!registry_.canStage(c)) return "Invalid, duplicate key or registry full";
    access_.reset();
    pending_ = c;
    deadline_ = esp_timer_get_time() + kEnrollmentUs;
    status_ = "Waiting for a pre-personalized DESFire card";
    return nullptr;
}

const char* Manager::startProvision(std::string_view label) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    if (!storageReady_ || !rngReady_ || !vaultUnlocked_ || reviewRequired_ || pending_ || provision_)
        return "Unlock and review vault; cancel existing enrollment first";
    if (!validLabel(label) || registry_.entries().size() >= kMaxCards)
        return "Invalid card name or no unused slot (16 records)";
    access_.reset();
    provision_.emplace();
    auto& p = *provision_;
    if (mbedtls_ctr_drbg_random(&drbg_, p.id.data(), p.id.size()) != 0 || !validKey(p.id)) {
        provision_.reset(); rngReady_ = mqttEnabled_ = false;
        return "Secure RNG unavailable";
    }
    std::copy(label.begin(),label.end(),p.card.label.begin());
    p.card.aid=kProvisionAid; p.card.keyNo=1; p.card.persistent=true;
    deadline_=esp_timer_get_time()+kEnrollmentUs;
    status_="Present a dedicated blank DESFire EV2/EV3 card (read-only inspection)";
    return nullptr;
}

const char* Manager::confirmProvision(const CardUid& uid, const AesKey& id, const ProvisionKeys& keys) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    if (!provision_ || provision_->phase!=2 || provision_->id!=id || provision_->card.uid!=uid ||
        !storageReady_ || !rngReady_ || !vaultUnlocked_ || reviewRequired_ || registry_.find(uid) || !keys.valid())
        return "Inspection expired, mismatched card/session, or invalid keys";
    auto& p = *provision_;
    p.card.key=keys.access;
    if (!registry_.canStage(p.card)) {wipe(p.card.key.data(),p.card.key.size());return "Duplicate access key or registry full";}
    for (const auto& entry : registry_.entries()) {
        if (!entry.revoked && (entry.key==keys.admin || entry.key==keys.picc)) {
            wipe(p.card.key.data(),p.card.key.size());return "Key reuse is not allowed";
        }
    }
    p.keys=keys;p.phase=3;
    deadline_=esp_timer_get_time()+kEnrollmentUs;
    status_="Armed for ONE write attempt: present the SAME card and keep it still";
    return nullptr;
}

void Manager::cancel() {
    std::scoped_lock lock(mutex_);
    access_.reset();
    if (pending_ || provision_) {
        provision_.reset();
        pending_.reset();
        deadline_ = 0;
        status_ = "Enrollment cancelled";
    }
}

bool Manager::commitEnvelope(const std::vector<uint8_t>& envelope) {
    if (!nvs_ || !validVaultEnvelope(envelope) ||
        nvs_set_blob(nvs_, "cards_v2", envelope.data(), envelope.size()) != ESP_OK ||
        nvs_commit(nvs_) != ESP_OK) {
        // A commit error can be ambiguous: require restart before new writes;
        // never authenticate from a possibly superseded in-memory registry.
        storageReady_ = false;
        mqttEnabled_ = false;
        vaultExists_ = true;
        status_ = "Vault write failed; restart and inspect backup";
        return false;
    }
    vaultBlob_ = envelope;
    vaultExists_ = true;
    return true;
}

bool Manager::writeVault(const Registry& next, const VaultKey& key) {
    VaultNonce nonce{};
    if (!rngReady_ || mbedtls_ctr_drbg_random(&drbg_, nonce.data(), nonce.size()) != 0) {
        rngReady_ = false;
        mqttEnabled_ = false;
        return false;
    }
    std::vector<uint8_t> envelope;
    return sealVault(next, key, nonce, envelope) && commitEnvelope(envelope);
}

const char* Manager::createVault(const VaultKey& key, bool acceptLegacyRisk) {
    std::scoped_lock lock(mutex_);
    if (!nvs_ || !rngReady_ || vaultExists_ || pending_ || !validVaultKey(key))
        return "Cannot create vault in current state";
    Registry migrated;
    if (legacyPresent_) {
        if (!acceptLegacyRisk) return "Legacy migration requires confirmation";
        std::size_t n = 0;
        if (nvs_get_blob(nvs_, "cards_v1", nullptr, &n) != ESP_OK ||
            n < 2 || n > kMaxBlobBytes) return "Legacy registry unavailable";
        std::vector<uint8_t> old(n);
        const bool ok = nvs_get_blob(nvs_, "cards_v1", old.data(), &n) == ESP_OK &&
            n == old.size() && migrated.decode(old);
        wipe(old.data(), old.size());
        if (!ok) return "Legacy registry invalid; no changes made";
    }
    const Registry& source = legacyPresent_ ? migrated : registry_;
    if (!writeVault(source, key)) return "Vault could not be created";
    vaultKey_ = key;
    vaultUnlocked_ = storageReady_ = true;
    mqttEnabled_ = false;
    if (legacyPresent_) {
        registry_ = std::move(migrated);
        // Commit encrypted data BEFORE logically removing plaintext. A v2
        // envelope always wins at reboot, even if this erase fails.
        const bool erased = nvs_erase_key(nvs_, "cards_v1") == ESP_OK && nvs_commit(nvs_) == ESP_OK;
        legacyPresent_ = !erased;
        status_ = erased ? "Vault migrated; rotate previously plaintext card keys" :
                          "Vault migrated; legacy plaintext remains; rotate card keys";
    } else status_ = "Encrypted vault ready";
    return nullptr;
}

const char* Manager::unlockVault(const VaultKey& key) {
    std::scoped_lock lock(mutex_);
    return unlockVaultLocked(key);
}

const char* Manager::autoUnlockVault(const VaultKey& key) {
    std::scoped_lock lock(mutex_);
    if (autoPaused_ || reviewRequired_ || pending_ || provision_ || !rngReady_ || !eventSink_)
        return "Automatic recovery paused or unavailable";
    if (!vaultUnlocked_) {
        if (const char* error = unlockVaultLocked(key)) return error;
    } else {
        uint8_t difference = 0;
        for (size_t i=0;i<key.size();++i) difference |= key[i] ^ vaultKey_[i];
        if (difference || !storageReady_) return "Incorrect recovery key or unavailable vault";
    }
    access_.reset();
    mqttEnabled_ = true;
    status_ = "Encrypted vault automatically unlocked; MQTT enabled";
    return nullptr;
}

const char* Manager::unlockVaultLocked(const VaultKey& key) {
    if (!vaultExists_ || vaultUnlocked_ || !rngReady_ || !nvs_ || vaultBlob_.empty())
        return "Vault not available for unlock";
    // Re-read durable bytes; never unlock a stale cached backup after a write error.
    std::size_t n = 0;
    if (nvs_get_blob(nvs_, "cards_v2", nullptr, &n) != ESP_OK ||
        n < kVaultOverhead+2 || n > kMaxVaultBytes) return "Vault unavailable";
    std::vector<uint8_t> durable(n);
    Registry opened;
    if (nvs_get_blob(nvs_, "cards_v2", durable.data(), &n) != ESP_OK ||
        n != durable.size() || !openVault(durable, key, opened))
        return "Incorrect recovery key or corrupt vault";
    registry_ = std::move(opened);
    vaultBlob_.swap(durable);
    vaultKey_ = key;
    vaultUnlocked_ = storageReady_ = true;
    mqttEnabled_ = false;
    status_ = "Encrypted vault unlocked; MQTT disabled until enabled";
    return nullptr;
}

void Manager::lockVaultLocked() {
    access_.reset();
    provision_.reset();
    pending_.reset();
    deadline_ = 0;
    mqttEnabled_ = false;
    if (!vaultExists_) return;
    registry_ = Registry{};
    wipe(vaultKey_.data(), vaultKey_.size());
    vaultUnlocked_ = storageReady_ = false;
    status_ = "Encrypted vault locked";
}
void Manager::lockVault(bool pauseAutomatic) {
    std::scoped_lock lock(mutex_);
    if (pauseAutomatic) autoPaused_ = true;
    lockVaultLocked();
}

std::vector<uint8_t> Manager::backupVault() {
    std::scoped_lock lock(mutex_);
    // Read the committed envelope rather than serving an old cached version.
    std::size_t n = 0;
    if (!vaultExists_ || !nvs_ || nvs_get_blob(nvs_, "cards_v2", nullptr, &n) != ESP_OK ||
        n < kVaultOverhead+2 || n > kMaxVaultBytes) return {};
    std::vector<uint8_t> out(n);
    if (nvs_get_blob(nvs_, "cards_v2", out.data(), &n) != ESP_OK ||
        n != out.size() || !validVaultEnvelope(out)) return {};
    return out;
}

const char* Manager::restoreVault(const VaultKey& key, const std::vector<uint8_t>& envelope) {
    std::scoped_lock lock(mutex_);
    if (!nvs_ || !rngReady_ || vaultUnlocked_ || pending_ || !registry_.entries().empty() ||
        (legacyPresent_ && !vaultExists_)) return "Lock vault or clear volatile test credentials before restore";
    Registry restored;
    if (!openVault(envelope, key, restored)) return "Backup authentication failed; no changes made";
    // Persist the review marker BEFORE replacing credentials. Even a reboot
    // must not auto-arm a restored, potentially older credential registry.
    const uint8_t needsReview = 1;
    reviewRequired_ = true;
    if (nvs_set_blob(nvs_, "review_v2", &needsReview, 1) != ESP_OK ||
        nvs_commit(nvs_) != ESP_OK) return "Cannot persist recovery review marker";
    // Re-encrypt with a fresh nonce before committing; never import a raw
    // plaintext backup, and leave the restored vault locked pending review.
    if (!writeVault(restored, key)) return "Could not commit restored vault";
    autoPaused_ = true; // require explicit review before any auto recovery
    lockVaultLocked();
    status_ = "Backup restored; unlock and review revoked cards before enabling MQTT";
    return nullptr;
}

const char* Manager::confirmRestoredVault() {
    std::scoped_lock lock(mutex_);
    if (!reviewRequired_ || !vaultUnlocked_ || !storageReady_ || !nvs_)
        return "Unlock restored vault before reviewing credentials";
    if (nvs_erase_key(nvs_, "review_v2") != ESP_OK || nvs_commit(nvs_) != ESP_OK)
        return "Cannot clear recovery review marker";
    reviewRequired_ = false;
    autoPaused_ = false; // HA may recover after explicit reviewed confirmation
    status_ = "Restore reviewed; secure MQTT may be enabled";
    return nullptr;
}

bool Manager::save(const Registry& next) {
    auto blob = next.encode();
    auto old = registry_.encode();
    const bool unchanged = blob == old;
    wipe(old.data(), old.size());
    wipe(blob.data(), blob.size());
    // Volatile credentials are never written. Persistent ones require an
    // explicitly unlocked vault, even on an otherwise unencrypted firmware.
    if (unchanged) return true;
    if (!vaultUnlocked_ || !writeVault(next, vaultKey_)) {
        storageReady_ = false;
        mqttEnabled_ = false;
        return false;
    }
    return true;
}

const char* Manager::revoke(const CardUid& uid) {
    std::scoped_lock lock(mutex_);
    if (!storageReady_) return "Credential storage unavailable";
    // Do not allow another pending enrollment to turn a just-revoked card
    // into an active credential without deliberately starting a new session.
    access_.reset();
    provision_.reset();
    pending_.reset();
    deadline_ = 0;
    const auto result = registry_.revoke(uid, [this](const Registry& next) { return save(next); });
    if (result == RegistryResult::Ok) status_ = "Card revoked";
    return report(result);
}

bool Manager::handle(INfcReader& reader, const std::vector<uint8_t>& bytes,
                     uint8_t sak, bool candidate, bool nativeCandidate) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    access_.reset(); // newest non-HomeKey scan supersedes any unclaimed result
    // HomeKey is processed before this method. While the native enrollment
    // is active, consume ISO-DEP scans, never emit access or generic UID events.
    if (provision_ && ((sak & 0x20) || bytes.size()==CardUid{}.size())) {
        auto& p=*provision_;
        if (p.phase==2) return true; // waiting for explicit confirmation, no writes
        CardUid uid{};
        if (!nativeCandidate || !candidate || !(sak & 0x20) || bytes.size()!=uid.size()) {
            provision_.reset(); deadline_=0; status_="Not a supported stable-UID card; no writes";return true;
        }
        std::copy(bytes.begin(),bytes.end(),uid.begin());
        if (!validUid(uid) || registry_.find(uid) || (p.phase==3 && p.card.uid!=uid)) {
            provision_.reset(); deadline_=0; status_="Wrong or registered card; no writes";return true;
        }
        MbedtlsAuthCrypto crypto(drbg_);
        if (p.phase==1) {
            const auto result=inspectBlankCard(reader,crypto);
            if(result==ProvisionResult::Ready) {
                p.card.uid=uid;p.phase=2;deadline_=esp_timer_get_time()+180LL*1000000;
                status_="Blank factory card inspected. Remove it; save recovery keys and confirm.";
            } else {
                provision_.reset(); deadline_=0;status_=provisionResult(result);
                if(result==ProvisionResult::CryptoFailed)rngReady_=mqttEnabled_=false;
            }
            return true;
        }
        const auto result=personalizeBlankCard(reader,crypto,crypto,p.keys);
        if(result==ProvisionResult::Ready) {
            const auto stored=registry_.addVerified(p.card,[this](const Registry& next){return save(next);});
            status_=stored==RegistryResult::Ok ? "Card personalized, authenticated and registered; no access event" :
                "Card personalized but registry save failed; retain recovery file";
        } else {
            status_=provisionResult(result);
            if(result==ProvisionResult::CryptoFailed)rngReady_=mqttEnabled_=false;
        }
        provision_.reset();deadline_=0;return true;
    }
    // A locked/corrupt vault hides its UID selectors. Consume all ISO-DEP
    // and all seven-byte tags after the HomeKey path, rather than exposing
    // a secure card as a legacy UID event. Ordinary four-byte tags still work.
    if (!storageReady_ && (vaultExists_ || legacyPresent_ || !nvs_))
        return (sak & 0x20) || bytes.size() == CardUid{}.size();
    CardUid uid{};
    if (bytes.size() != uid.size()) {
        // Random UID mode is unsupported. Consume an ISO-DEP enrollment
        // attempt without falling back to the legacy UID authorization path.
        if ((sak & 0x20) && pending_) {
            pending_.reset();
            deadline_ = 0;
            status_ = "Enrollment failed: stable seven-byte UID required";
            return true;
        }
        return candidate; // recognized DESFire never becomes a UID-only event
    }
    std::copy(bytes.begin(), bytes.end(), uid.begin());
    const Credential* known = registry_.find(uid);

    // Known UID selectors are always consumed, even when their ISO-DEP
    // bit or diagnostic response is false. No fallback to generic UID.
    const bool enrollment = pending_ && (sak & 0x20) && (!known || known->revoked);
    if (!known && !enrollment) {
        if (candidate && !pending_ && validUid(uid)) {
            Credential unknown;
            unknown.uid = uid;
            status_ = "Unknown DESFire card rejected";
            reportAccess(unknown, AccessReason::UnknownCard);
        }
        return candidate; // unknown DESFire never enters legacy UID allowlist
    }
    // Never emit an access event while a provisioning window is active.
    if (pending_ && known && !known->revoked) return true;
    if (enrollment) {
        Credential c = *pending_;
        pending_.reset();  // one NFC attempt only
        deadline_ = 0;
        c.uid = uid;
        if (!storageReady_ || !rngReady_ || !candidate) {
            status_ = "Enrollment failed: not a supported DESFire candidate";
            return true;
        }
        MbedtlsAuthCrypto crypto(drbg_);
        const auto result = authenticateEv2First(reader, crypto, c.aid, c.keyNo, c.key);
        if (result != AuthStatus::Authenticated) {
            if (result == AuthStatus::CryptoError) rngReady_ = false;
            status_ = "Enrollment failed: card did not authenticate";
            ESP_LOGW(kTag, "Enrollment rejected (no lock event)");
            return true;
        }
        const auto stored = registry_.addVerified(c, [this](const Registry& next) { return save(next); });
        const char* error = report(stored);
        status_ = error ? error : "Card verified and registered (no access event)";
        ESP_LOGI(kTag, "%s", status_);
        return true;
    }

    if (!storageReady_ || !rngReady_ || known->revoked || !(sak & 0x20)) {
        status_ = known->revoked ? "Revoked card rejected" : "Card rejected";
        reportAccess(*known, known->revoked ? AccessReason::Revoked :
            (!storageReady_ || !rngReady_) ? AccessReason::Unavailable : AccessReason::InvalidTag);
        return true;
    }
    MbedtlsAuthCrypto crypto(drbg_);
    const auto result = authenticateEv2First(reader, crypto, known->aid, known->keyNo, known->key);
    if (result == AuthStatus::CryptoError) rngReady_ = false;
    const bool verified = result == AuthStatus::Authenticated;
    status_ = verified ? "Card authenticated (no local unlock)" : "Card authentication rejected";
    reportAccess(*known, verified ? AccessReason::Verified : AccessReason::Failed);
    ESP_LOGI(kTag, "%s", status_);
    return true;
}

} // namespace desfire
