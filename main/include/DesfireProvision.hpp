#pragma once
#include "DesfireRegistry.hpp"

namespace desfire {
// Narrow experimental personalization profile: dedicated, blank factory DES
// cards, AES app with two independently generated keys. No format/delete.
inline constexpr ApplicationId kProvisionAid{0x01,0x4b,0x48};
struct ProvisionKeys {
    AesKey picc{}, admin{}, access{};
    ~ProvisionKeys() { wipe(this, sizeof(*this)); }
    bool valid() const;
};
class ProvisionCrypto {
public:
    virtual ~ProvisionCrypto() = default;
    virtual bool random(uint8_t* out, size_t n) = 0;
    // DES (first 8 key bytes) or AES128, a single block, no IV or padding.
    virtual bool block(bool aes, const AesKey& key, bool encrypt,
                       const uint8_t* in, uint8_t* out) = 0;
};
enum class ProvisionResult : uint8_t {
    Ready, NotBlank, FactoryAuthFailed, PiccChange, PiccVerify, PiccSettings,
    AppCreate, AppVerify, AccessChange, AdminChange, FinalVerify, CryptoFailed
};
const char* provisionResult(ProvisionResult result);
// Read-only select/authenticate/list; never issues a mutating command.
ProvisionResult inspectBlankCard(INfcReader& reader, ProvisionCrypto& crypto);
// Repeats read-only preflight before the first write. Caller must verify the
// scanned UID matches the inspected card and retain all keys offline first.
// A failure at/after PiccChange may have modified card state; never retry or
// roll back automatically. Final AES key check is mandatory before registration.
ProvisionResult personalizeBlankCard(INfcReader& reader, ProvisionCrypto& crypto,
                                      AuthCrypto& ev2, const ProvisionKeys& keys);
} // namespace desfire
