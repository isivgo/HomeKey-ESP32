#pragma once

#include "DesfireRegistry.hpp"
#include "mbedtls/ctr_drbg.h"
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include <nvs.h>

namespace desfire {

struct PublicCard {
    CardUid uid;
    std::string label;
    bool persistent;
    bool revoked;
};
struct RegistryStatus {
    bool storageReady = false;
    bool rngReady = false;
    unsigned pendingSeconds = 0;
    std::string status;
    std::vector<PublicCard> cards;
};

// Separate from the HomeKey credential store and lock/MQTT event logic.
class Manager {
public:
    static Manager& instance();
    // Call once at startup, before Wi-Fi, Bluetooth or ADC is initialized.
    void begin();
    RegistryStatus snapshot();
    const char* stage(const Credential& credential);
    void cancel();
    const char* revoke(const CardUid& uid);
    void expire();

    // NFC polling task only. Returns true if the tag belongs to this
    // experimental flow; suppress legacy TAG_TAP for consumed tags.
    // Never publishes a lock event or an authenticated MQTT event in v0.9.3.
    bool handle(INfcReader& reader, const std::vector<uint8_t>& uid,
                uint8_t sak, bool candidate);
private:
    Manager() = default;
    ~Manager();
    bool initRng();
    static int entropy(void* context, unsigned char* output, std::size_t length);
    void expireLocked(int64_t now);
    bool save(const Registry& next);

    std::mutex mutex_;
    Registry registry_;
    std::optional<Credential> pending_;
    int64_t deadline_ = 0;
    bool storageReady_ = false, rngReady_ = false, initialized_ = false;
    bool seedWindow_ = false;
    nvs_handle_t nvs_ = 0;
    mbedtls_ctr_drbg_context drbg_{};
    const char* status_ = "Not initialized";
};

} // namespace desfire
