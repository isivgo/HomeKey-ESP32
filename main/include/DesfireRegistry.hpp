#pragma once

#include "DesfireAuth.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>
#include <vector>

namespace desfire {

inline constexpr std::size_t kMaxCards = 16;
inline constexpr std::size_t kLabelBytes = 40;
using CardUid = std::array<uint8_t, 7>;

void wipe(void* data, std::size_t length);
bool validKey(const AesKey& key);
bool validLabel(std::string_view label);
bool validUid(const CardUid& uid);
bool decodeHex(std::string_view text, uint8_t* output, std::size_t length);

struct Credential {
    CardUid uid{};
    ApplicationId aid{};
    uint8_t keyNo = 0;
    AesKey key{};
    std::array<char, kLabelBytes + 1> label{};
    bool persistent = false;
    bool revoked = false;
    ~Credential() { wipe(key.data(), key.size()); }
    std::string_view name() const { return std::string_view(label.data()); }
};

enum class RegistryResult : uint8_t {
    Ok, Invalid, Duplicate, Full, NotFound, StorageError
};

class Registry {
public:
    using Commit = std::function<bool(const Registry&)>;
    const std::vector<Credential>& entries() const { return entries_; }
    const Credential* find(const CardUid& uid) const;
    bool canStage(const Credential& credential) const;

    // Only call after a successful cryptographic authentication on the NFC task.
    RegistryResult addVerified(const Credential& credential, const Commit& commit);
    // Revocation keeps a UID selector tombstone but removes the key.
    RegistryResult revoke(const CardUid& uid, const Commit& commit);

    // Explicit, versioned byte encoding. Only persistent records are encoded.
    // These bytes contain raw keys; caller must protect/wipe them.
    std::vector<uint8_t> encode() const;
    bool decode(const std::vector<uint8_t>& blob);
private:
    std::vector<Credential> entries_;
    bool validRecord(const Credential& credential) const;
};

} // namespace desfire
