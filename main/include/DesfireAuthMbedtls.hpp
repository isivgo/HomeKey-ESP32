#pragma once

#include "DesfireAuth.hpp"
#include "DesfireProvision.hpp"
#include "mbedtls/ctr_drbg.h"

namespace desfire {

// The future enrollment/credential controller must supply a successfully
// seeded CTR-DRBG with a real entropy source, including for Ethernet-only
// devices. This adapter does not initialize or silently replace that source.
class MbedtlsAuthCrypto final : public AuthCrypto, public ProvisionCrypto {
public:
    explicit MbedtlsAuthCrypto(mbedtls_ctr_drbg_context& seededDrbg) : drbg_(seededDrbg) {}
    bool random(uint8_t* output, std::size_t length) override;
    bool cbc(const AesKey& key, bool encrypt, const uint8_t* input,
             std::size_t length, uint8_t* output) override;
    bool block(bool aes, const AesKey& key, bool encrypt,
               const uint8_t* in, uint8_t* out) override;
private:
    mbedtls_ctr_drbg_context& drbg_;
};

} // namespace desfire
