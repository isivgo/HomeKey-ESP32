#include "DesfireVault.hpp"
#include <algorithm>
#include <utility>
namespace desfire {
namespace {
constexpr std::array<uint8_t, 4> kHeader{'D','F','V',2};
constexpr size_t kPrefix = kHeader.size() + VaultNonce{}.size();
constexpr size_t kTagSize = 16;
struct SecretBytes {
    std::vector<uint8_t> bytes;
    ~SecretBytes() { wipe(bytes.data(), bytes.size()); }
};
}
bool validVaultKey(const VaultKey& key) {
    return !std::all_of(key.begin(), key.end(), [&](uint8_t b){return b == key.front();});
}
bool validVaultEnvelope(const std::vector<uint8_t>& envelope) {
    return envelope.size() >= kVaultOverhead + 2 && envelope.size() <= kMaxVaultBytes &&
        std::equal(kHeader.begin(), kHeader.end(), envelope.begin());
}
bool sealVault(const Registry& registry, const VaultKey& key,
               const VaultNonce& nonce, std::vector<uint8_t>& envelope) {
    if (!validVaultKey(key)) return false;
    SecretBytes plain{registry.encode()};
    if (plain.bytes.size() < 2 || plain.bytes.size() > kMaxVaultPlaintext) return false;
    std::vector<uint8_t> out(kVaultOverhead + plain.bytes.size());
    std::copy(kHeader.begin(), kHeader.end(), out.begin());
    std::copy(nonce.begin(), nonce.end(), out.begin() + kHeader.size());
    if (!vaultGcm(true, key, nonce, out.data(), kPrefix, plain.bytes.data(),
                  plain.bytes.size(), out.data() + kPrefix,
                  out.data() + kPrefix + plain.bytes.size())) return false;
    envelope.swap(out);
    return true;
}
bool openVault(const std::vector<uint8_t>& envelope, const VaultKey& key,
               Registry& registry) {
    if (!validVaultKey(key) || !validVaultEnvelope(envelope)) return false;
    const size_t size = envelope.size() - kVaultOverhead;
    VaultNonce nonce{};
    std::copy_n(envelope.begin()+kHeader.size(), nonce.size(), nonce.begin());
    std::array<uint8_t,kTagSize> tag{};
    std::copy_n(envelope.end()-kTagSize, tag.size(), tag.begin());
    SecretBytes plain{std::vector<uint8_t>(size)};
    if (!vaultGcm(false, key, nonce, envelope.data(), kPrefix,
                  envelope.data()+kPrefix, size, plain.bytes.data(), tag.data())) return false;
    Registry next;
    if (!next.decode(plain.bytes)) return false;
    registry = std::move(next);
    return true;
}
}
