#pragma once
#include <cstddef>
#include <cstdint>
#include <cassert>
constexpr int MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED = -1;
struct mbedtls_ctr_drbg_context { bool seeded; };
inline void mbedtls_ctr_drbg_init(mbedtls_ctr_drbg_context* ctx) { ctx->seeded = false; }
inline void mbedtls_ctr_drbg_free(mbedtls_ctr_drbg_context*) {}
inline void mbedtls_ctr_drbg_set_reseed_interval(mbedtls_ctr_drbg_context*, int interval) { assert(interval == 4096); }
inline int mbedtls_ctr_drbg_seed(mbedtls_ctr_drbg_context* ctx,
    int (*entropy)(void*, unsigned char*, std::size_t), void* arg,
    const unsigned char*, std::size_t) {
    unsigned char bytes[48]{};
    const int result = entropy(arg, bytes, sizeof(bytes));
    ctx->seeded = result == 0;
    return result;
}
// Deterministic UNIQUE test nonces only; never used in firmware.
inline int mbedtls_ctr_drbg_random(void* arg, unsigned char* output, std::size_t length) {
    auto* ctx=static_cast<mbedtls_ctr_drbg_context*>(arg);
    static unsigned count=0;
    if(!ctx->seeded)return -1;
    ++count;
    for(std::size_t i=0;i<length;++i) output[i]=static_cast<unsigned char>(count+i);
    return 0;
}
