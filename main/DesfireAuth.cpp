#include "DesfireAuth.hpp"
#include "NfcReader.hpp"

#include <algorithm>
#include <vector>

namespace desfire {
namespace {

constexpr uint32_t kTimeoutMs = 500;
template <std::size_t N> struct Secret {
    std::array<uint8_t, N> bytes{};
    ~Secret() {
        // Volatile stores prevent the compiler from eliminating the wipe.
        volatile uint8_t* p = bytes.data();
        for (std::size_t i = 0; i < N; ++i) p[i] = 0;
    }
};

AuthStatus frameStatus(const std::vector<uint8_t>& frame,
                       std::size_t size, uint8_t expected) {
    if (frame.size() < 2 || frame[frame.size() - 2] != 0x91)
        return AuthStatus::MalformedResponse;
    if (frame.back() != expected) return AuthStatus::Rejected;
    if (frame.size() != size + 2) return AuthStatus::MalformedResponse;
    return AuthStatus::Authenticated;
}

} // namespace

AuthStatus authenticateEv2First(INfcReader& reader, AuthCrypto& crypto,
                               const ApplicationId& aid, uint8_t keyNo,
                               const AesKey& key) {
    // No PICC master application, reserved key numbers, or transport keys.
    // Enrollment must supply a provisioned, unique AES key.
    if (aid == ApplicationId{} || keyNo > 13 ||
        std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0; }) ||
        std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0xFF; }))
        return AuthStatus::InvalidCredential;

    Secret<16> rndA, rndB;
    Secret<32> plain, encrypted, answer;
    if (!crypto.random(rndA.bytes.data(), rndA.bytes.size()))
        return AuthStatus::CryptoError;

    std::vector<uint8_t> response;
    const auto exchange = [&](const std::vector<uint8_t>& command,
                              std::size_t expectedLen, uint8_t status) {
        response.clear();
        if (!reader.exchangeApdu(command, response, kTimeoutMs))
            return AuthStatus::TransportError;
        return frameStatus(response, expectedLen, status);
    };

    auto status = exchange({0x90, 0x5A, 0, 0, 3, aid[0], aid[1], aid[2], 0}, 0, 0);
    if (status != AuthStatus::Authenticated) return status;

    // AuthenticateEV2First, KeyNo followed by LenCap=0.
    status = exchange({0x90, 0x71, 0, 0, 2, keyNo, 0, 0}, 16, 0xAF);
    if (status != AuthStatus::Authenticated) return status;
    if (!crypto.cbc(key, false, response.data(), 16, rndB.bytes.data()))
        return AuthStatus::CryptoError;

    // RndA || rotated RndB. Every CBC message uses a fresh zero IV.
    std::copy(rndA.bytes.begin(), rndA.bytes.end(), plain.bytes.begin());
    for (std::size_t i = 0; i < 16; ++i)
        plain.bytes[16 + i] = rndB.bytes[(i + 1) % 16];
    if (!crypto.cbc(key, true, plain.bytes.data(), 32, encrypted.bytes.data()))
        return AuthStatus::CryptoError;

    std::vector<uint8_t> command{0x90, 0xAF, 0, 0, 32};
    command.insert(command.end(), encrypted.bytes.begin(), encrypted.bytes.end());
    command.push_back(0);
    status = exchange(command, 32, 0);
    if (status != AuthStatus::Authenticated) return status;
    if (!crypto.cbc(key, false, response.data(), 32, answer.bytes.data()))
        return AuthStatus::CryptoError;

    // TI (4) || RndA' (16) || PDcap2 (6) || PCDcap2 (6).
    // Compare every byte, including the zero PCDcap2 requested by LenCap=0.
    uint8_t mismatch = 0;
    for (std::size_t i = 0; i < 16; ++i)
        mismatch |= answer.bytes[4 + i] ^ rndA.bytes[(i + 1) % 16];
    for (std::size_t i = 26; i < 32; ++i) mismatch |= answer.bytes[i];
    return mismatch == 0 ? AuthStatus::Authenticated : AuthStatus::ChallengeMismatch;
}

} // namespace desfire
