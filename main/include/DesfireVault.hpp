#pragma once
#include "DesfireRegistry.hpp"
#include <array>
#include <vector>

namespace desfire {
using VaultKey = std::array<uint8_t, 32>;
using VaultNonce = std::array<uint8_t, 12>;
inline constexpr size_t kMaxVaultPlaintext = 2048;
inline constexpr size_t kVaultOverhead = 4 + 12 + 16;
inline constexpr size_t kMaxVaultBytes = kMaxVaultPlaintext + kVaultOverhead;

// Platform crypto adapter: AES-256-GCM, full 128-bit tag. No unauthenticated
// plaintext may be returned to callers. Header is authenticated as AAD.
bool vaultGcm(bool encrypt, const VaultKey& key, const VaultNonce& nonce,
              const uint8_t* aad, size_t aadLen, const uint8_t* input,
              size_t length, uint8_t* output, uint8_t* tag);
bool validVaultKey(const VaultKey& key);
bool validVaultEnvelope(const std::vector<uint8_t>& envelope);
bool sealVault(const Registry& registry, const VaultKey& key,
               const VaultNonce& nonce, std::vector<uint8_t>& envelope);
bool openVault(const std::vector<uint8_t>& envelope, const VaultKey& key,
               Registry& registry);
} // namespace desfire
