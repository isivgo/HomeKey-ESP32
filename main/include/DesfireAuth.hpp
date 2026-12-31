#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

class INfcReader;

namespace desfire {

using AesKey = std::array<uint8_t, 16>;
// AID bytes are in native on-wire order (least significant byte first).
using ApplicationId = std::array<uint8_t, 3>;

class AuthCrypto {
public:
    virtual ~AuthCrypto() = default;
    // Must be cryptographically secure and freshly generated for each attempt.
    // Return false if the CSPRNG cannot produce bytes. Never use a fallback PRNG.
    virtual bool random(uint8_t* output, std::size_t length) = 0;
    // AES-128-CBC without padding, with a new all-zero IV for each message.
    virtual bool cbc(const AesKey& key, bool encrypt, const uint8_t* input,
                     std::size_t length, uint8_t* output) = 0;
};

enum class AuthStatus : uint8_t {
    Authenticated, InvalidCredential, TransportError, Rejected,
    MalformedResponse, CryptoError, ChallengeMismatch
};

// Mutual authentication with a configured DESFire AES application key.
// No writes or unlock events. Does not export a secure-messaging session.
// Caller owns the selected RF target, key lifetime and secure RNG; release
// the target on every outcome. No caller may treat UID/version as authentication.
AuthStatus authenticateEv2First(INfcReader& reader, AuthCrypto& crypto,
                               const ApplicationId& aid, uint8_t keyNo,
                               const AesKey& key);

} // namespace desfire
