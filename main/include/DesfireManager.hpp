#pragma once

#include "DesfireAccessEvent.hpp"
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
    bool mqttEnabled = false;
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
    // Set once before the polling task starts. The sink must not call Manager.
    using EventSink = std::function<bool(const AccessEvent&)>;
    void setEventSink(EventSink sink);
    // Session-only opt-in: reboot/OTA always disarms experimental events.
    const char* setMqttEnabled(bool enabled);

    // NFC polling task only. Returns true if the tag belongs to this
    // experimental flow; suppress legacy TAG_TAP for consumed tags.
    // May notify the dedicated MQTT sink after a registered card check; never a lock event.
    bool handle(INfcReader& reader, const std::vector<uint8_t>& uid,
                uint8_t sak, bool candidate);
private:
    Manager() = default;
    ~Manager();
    bool initRng();
    static int entropy(void* context, unsigned char* output, std::size_t length);
    void expireLocked(int64_t now);
    bool save(const Registry& next);
    void reportAccess(const Credential& credential, AccessReason reason);

    std::mutex mutex_;
    Registry registry_;
    std::optional<Credential> pending_;
    int64_t deadline_ = 0;
    bool storageReady_ = false, rngReady_ = false, initialized_ = false;
    bool seedWindow_ = false;
    bool mqttEnabled_ = false;
    EventSink eventSink_;
    nvs_handle_t nvs_ = 0;
    mbedtls_ctr_drbg_context drbg_{};
    const char* status_ = "Not initialized";
};

} // namespace desfire
