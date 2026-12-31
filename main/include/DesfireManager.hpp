#pragma once

#include "DesfireAccessEvent.hpp"
#include "DesfireVault.hpp"
#include "DesfireProvision.hpp"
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
    bool vaultExists = false, vaultUnlocked = false, legacyPresent = false, autoPaused = false, reviewRequired = false;
    unsigned pendingSeconds = 0;
    unsigned provisionPhase = 0; // 0 idle, 1 inspect, 2 await explicit confirmation, 3 armed
    CardUid provisionUid{};
    AesKey provisionId{};
    std::string provisionLabel;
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
    const char* startProvision(std::string_view label);
    const char* confirmProvision(const CardUid& uid, const AesKey& id, const ProvisionKeys& keys);
    const char* revoke(const CardUid& uid);
    void expire();
    // Set once before the polling task starts. The sink must not call Manager.
    using EventSink = std::function<bool(const AccessEvent&)>;
    void setEventSink(EventSink sink);
    // Session-only opt-in: HA may securely re-arm after reboot.
    const char* setMqttEnabled(bool enabled);
    // One-time redemption over authenticated HTTPS. Never opens a lock.
    // In-memory only, expires by monotonic clock, newest tap supersedes old.
    std::optional<AccessEvent> claimAccess(const AccessId& id, const CardUid& uid);
    const char* createVault(const VaultKey& key, bool acceptLegacyRisk);
    const char* unlockVault(const VaultKey& key);
    const char* autoUnlockVault(const VaultKey& key);
    void lockVault(bool pauseAutomatic = true);
    const char* confirmRestoredVault();
    std::vector<uint8_t> backupVault();
    const char* restoreVault(const VaultKey& key, const std::vector<uint8_t>& envelope);

    // NFC polling task only. Returns true if the tag belongs to this
    // experimental flow; suppress legacy TAG_TAP for consumed tags.
    // May notify the dedicated MQTT sink after a registered card check; never a lock event.
    bool handle(INfcReader& reader, const std::vector<uint8_t>& uid,
                uint8_t sak, bool candidate, bool nativeCandidate = false);
private:
    Manager() = default;
    ~Manager();
    bool initRng();
    static int entropy(void* context, unsigned char* output, std::size_t length);
    void expireLocked(int64_t now);
    bool save(const Registry& next);
    bool writeVault(const Registry& next, const VaultKey& key);
    bool commitEnvelope(const std::vector<uint8_t>& envelope);
    void lockVaultLocked();
    const char* unlockVaultLocked(const VaultKey& key);
    void reportAccess(const Credential& credential, AccessReason reason);

    std::mutex mutex_;
    Registry registry_;
    struct PendingAccess {
        AccessEvent event;
        int64_t createdUs;
    };
    std::optional<PendingAccess> access_;
    std::optional<Credential> pending_;
    struct ProvisionState {
        unsigned phase = 1;
        AesKey id{};
        Credential card{};
        ProvisionKeys keys{};
    };
    std::optional<ProvisionState> provision_;
    int64_t deadline_ = 0;
    bool storageReady_ = false, rngReady_ = false, initialized_ = false;
    bool seedWindow_ = false;
    bool mqttEnabled_ = false;
    bool vaultExists_ = false, vaultUnlocked_ = false, legacyPresent_ = false, autoPaused_ = false, reviewRequired_ = false;
    VaultKey vaultKey_{};
    std::vector<uint8_t> vaultBlob_;
    EventSink eventSink_;
    nvs_handle_t nvs_ = 0;
    mbedtls_ctr_drbg_context drbg_{};
    const char* status_ = "Not initialized";
};

} // namespace desfire
