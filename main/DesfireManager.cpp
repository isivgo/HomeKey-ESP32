#include "DesfireManager.hpp"
#include "DesfireAuthMbedtls.hpp"
#include "NfcReader.hpp"

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "bootloader_random.h"
#include <algorithm>
#include <utility>

namespace desfire {
namespace {
constexpr char kTag[] = "DESFire";
constexpr int64_t kEnrollmentUs = 60LL * 1000000;
constexpr std::size_t kMaxBlobBytes = 2048;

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
    const unsigned char personalization[] = "HomeKey-ESP32 DESFire v0.9.4";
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
    std::size_t size = 0;
    const esp_err_t read = nvs_get_blob(nvs_, "cards_v1", nullptr, &size);
    if (read == ESP_ERR_NVS_NOT_FOUND) {
        storageReady_ = true;
    } else if (read == ESP_OK && size >= 2 && size <= kMaxBlobBytes) {
        std::vector<uint8_t> blob(size);
        storageReady_ = nvs_get_blob(nvs_, "cards_v1", blob.data(), &size) == ESP_OK &&
                        size == blob.size() && registry_.decode(blob);
        wipe(blob.data(), blob.size());
    }
    status_ = !storageReady_ ? "Credential storage invalid; no authentication" :
              !rngReady_ ? "Secure RNG unavailable; no authentication" :
              "Ready (MQTT events disabled; no local unlock)";
    ESP_LOGI(kTag, "Registry: %s", status_);
}

void Manager::expireLocked(int64_t now) {
    if (pending_ && now >= deadline_) {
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
    out.pendingSeconds = pending_ ? static_cast<unsigned>((deadline_ - now + 999999) / 1000000) : 0;
    out.status = status_;
    for (const auto& c : registry_.entries())
        out.cards.push_back({c.uid, std::string(c.name()), c.persistent, c.revoked});
    return out;
}

void Manager::setEventSink(EventSink sink) {
    std::scoped_lock lock(mutex_);
    eventSink_ = std::move(sink);
}

const char* Manager::setMqttEnabled(bool enabled) {
    std::scoped_lock lock(mutex_);
    if (enabled && (!storageReady_ || !rngReady_ || !eventSink_))
        return "Secure authentication unavailable";
    mqttEnabled_ = enabled;
    return nullptr;
}

void Manager::reportAccess(const Credential& credential, AccessReason reason) {
    if (!mqttEnabled_ || !eventSink_) return;
    // Serialize revocation, disable and event submission with the card check.
    // The sink drops events if the broker is disconnected or transport is unsafe.
    const AccessEvent event{credential.uid, std::string(credential.name()), reason};
    if (!eventSink_(event)) {
        status_ = reason == AccessReason::Verified
            ? "Card authenticated; MQTT event not sent"
            : "Card rejected; MQTT event not sent";
    }
}

const char* Manager::stage(const Credential& c) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
    if (!storageReady_ || !rngReady_) return "Secure credential management unavailable";
    if (pending_) return "Enrollment already pending; cancel or wait for expiry";
    if (!registry_.canStage(c)) return "Invalid, duplicate key or registry full";
    pending_ = c;
    deadline_ = esp_timer_get_time() + kEnrollmentUs;
    status_ = "Waiting for a pre-personalized DESFire card";
    return nullptr;
}

void Manager::cancel() {
    std::scoped_lock lock(mutex_);
    if (pending_) {
        pending_.reset();
        deadline_ = 0;
        status_ = "Enrollment cancelled";
    }
}

bool Manager::save(const Registry& next) {
    auto blob = next.encode();
    auto old = registry_.encode();
    const bool unchanged = blob == old;
    wipe(old.data(), old.size());
    // Volatile credentials are never written to flash.
    const bool success = unchanged || (nvs_set_blob(nvs_, "cards_v1", blob.data(), blob.size()) == ESP_OK &&
                                        nvs_commit(nvs_) == ESP_OK);
    wipe(blob.data(), blob.size());
    if (!success) {
        storageReady_ = false;  // inconsistent storage; block further authentication
        ESP_LOGE(kTag, "Credential persistence failed; authentication disabled");
    }
    return success;
}

const char* Manager::revoke(const CardUid& uid) {
    std::scoped_lock lock(mutex_);
    if (!storageReady_) return "Credential storage unavailable";
    // Do not allow another pending enrollment to turn a just-revoked card
    // into an active credential without deliberately starting a new session.
    pending_.reset();
    deadline_ = 0;
    const auto result = registry_.revoke(uid, [this](const Registry& next) { return save(next); });
    if (result == RegistryResult::Ok) status_ = "Card revoked";
    return report(result);
}

bool Manager::handle(INfcReader& reader, const std::vector<uint8_t>& bytes,
                     uint8_t sak, bool candidate) {
    std::scoped_lock lock(mutex_);
    expireLocked(esp_timer_get_time());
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
        return false;
    }
    std::copy(bytes.begin(), bytes.end(), uid.begin());
    const Credential* known = registry_.find(uid);

    // Known UID selectors are always consumed, even when their ISO-DEP
    // bit or diagnostic response is false. No fallback to generic UID.
    const bool enrollment = pending_ && (sak & 0x20) && (!known || known->revoked);
    if (!known && !enrollment) return false;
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
