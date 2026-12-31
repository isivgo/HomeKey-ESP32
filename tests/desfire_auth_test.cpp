#include "DesfireAuth.hpp"
#include "NfcReader.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <cassert>
#include <iostream>
#include <memory>
#include <string>

using namespace desfire;
using Bytes = std::vector<uint8_t>;
Bytes hex(const std::string& str) {
    Bytes out;
    assert(str.size() % 2 == 0);
    for (std::size_t i = 0; i < str.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(str.substr(i, 2), nullptr, 16)));
    return out;
}

struct Crypto : AuthCrypto {
    bool rngFail = false, aesFail = false;
    Bytes rnd = hex("B98F4C50CF1C2E084FD150E33992B048");
    bool random(uint8_t* out, std::size_t len) override {
        if (rngFail || len != rnd.size()) return false;
        std::copy(rnd.begin(), rnd.end(), out);
        return true;
    }
    bool cbc(const AesKey& key, bool encrypt, const uint8_t* in,
             std::size_t len, uint8_t* out) override {
        if (aesFail) return false;
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
            ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        uint8_t iv[16]{};
        int n = 0, f = 0;
        return ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_128_cbc(), nullptr,
                                      key.data(), iv, encrypt) == 1 &&
            EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1 &&
            EVP_CipherUpdate(ctx.get(), out, &n, in, static_cast<int>(len)) == 1 &&
            EVP_CipherFinal_ex(ctx.get(), out + n, &f) == 1 &&
            static_cast<std::size_t>(n + f) == len;
    }
};

struct Reader : INfcReader {
    unsigned calls = 0;
    unsigned failAt = 0;
    std::vector<Bytes> expected = {
        hex("905A00000312345600"), hex("9071000002030000"),
        hex("90AF0000206ae58d509238340ed17954cce99ed723566e833a59ab4460feec20718fc475ed00")
    };
    std::vector<Bytes> responses = {
        hex("9100"), hex("46a3d1290e9d874c724ac7d21ab6ff9d91AF"),
        hex("bc8c343db25af383854beb2bd48a5afd98dd8228b25bf27d45fb07c56e705bde9100")
    };
    bool exchangeApdu(const Bytes& in, Bytes& out, uint32_t) override {
        assert(calls < expected.size());
        assert(in == expected[calls]);
        if (++calls == failAt) return false;
        out = responses[calls - 1];
        return true;
    }
    bool init() override { return true; }
    void stop() override {}
    bool isConnected() const override { return true; }
    uint8_t getFwMajor() const override { return 0; }
    uint8_t getFwMinor() const override { return 0; }
    bool beginDiscovery() override { return true; }
    bool pollForTag(Bytes&, std::array<uint8_t, 2>&, uint8_t&, uint32_t) override { return false; }
    bool isTagStillPresent() override { return true; }
    void releaseTag() override {}
    void endDiscovery() override {}
    bool healthCheck() override { return true; }
    bool updateECP() override { return true; }
};

int main() {
    // Nonzero independent OpenSSL fixtures, with challenge layout from
    // NXP AN12196 Table 19. These are test keys, not live credentials.
    const AesKey key = {0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    const ApplicationId aid{0x12,0x34,0x56};
    Crypto crypto;
    auto auth = [&](Reader& reader) { return authenticateEv2First(reader, crypto, aid, 3, key); };
    { Reader r; assert(auth(r) == AuthStatus::Authenticated && r.calls == 3); }
    for (unsigned fail = 1; fail <= 3; ++fail) {
        Reader r; r.failAt = fail; assert(auth(r) == AuthStatus::TransportError);
    }
    { Reader r; r.responses[0] = hex("91A0"); assert(auth(r) == AuthStatus::Rejected && r.calls == 1); }
    { Reader r; r.responses[1] = hex("91AE"); assert(auth(r) == AuthStatus::Rejected && r.calls == 2); }
    { Reader r; r.responses[1].pop_back(); assert(auth(r) == AuthStatus::MalformedResponse); }
    { Reader r; r.responses[1] = hex("91AF"); assert(auth(r) == AuthStatus::MalformedResponse); }
    { Reader r; r.responses[2].push_back(0); assert(auth(r) == AuthStatus::MalformedResponse); }
    { Reader r; r.responses[2] = hex("91AE"); assert(auth(r) == AuthStatus::Rejected); }
    { Reader r; r.responses[2] = hex("844a58b82457c4d85655aa11c31f0cbcfe35a37f59189db790832a41bb60695a9100");
      assert(auth(r) == AuthStatus::ChallengeMismatch); }
    { Reader r; r.responses[2][0] ^= 0x80; assert(auth(r) == AuthStatus::ChallengeMismatch); }
    { Reader r; crypto.rngFail = true; assert(auth(r) == AuthStatus::CryptoError && !r.calls); crypto.rngFail = false; }
    { Reader r; crypto.aesFail = true; assert(auth(r) == AuthStatus::CryptoError && r.calls == 2); crypto.aesFail = false; }
    { Reader r; assert(authenticateEv2First(r, crypto, aid, 3, AesKey{}) == AuthStatus::InvalidCredential && !r.calls); }
    { Reader r; AesKey ff; ff.fill(0xff); assert(authenticateEv2First(r, crypto, aid, 3, ff) == AuthStatus::InvalidCredential && !r.calls); }
    { Reader r; assert(authenticateEv2First(r, crypto, ApplicationId{}, 3, key) == AuthStatus::InvalidCredential && !r.calls); }
    { Reader r; assert(authenticateEv2First(r, crypto, aid, 14, key) == AuthStatus::InvalidCredential && !r.calls); }
    std::cout << "DESFire EV2First: 18 cases passed\n";
}
