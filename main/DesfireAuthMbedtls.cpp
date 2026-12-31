#include "DesfireAuthMbedtls.hpp"
#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"

namespace desfire {

bool MbedtlsAuthCrypto::random(uint8_t* output, std::size_t length) {
    return output && length &&
           mbedtls_ctr_drbg_random(&drbg_, output, length) == 0;
}

bool MbedtlsAuthCrypto::cbc(const AesKey& key, bool encrypt, const uint8_t* input,
                            std::size_t length, uint8_t* output) {
    if (!input || !output || !length || (length % 16) != 0) return false;
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    uint8_t iv[16]{};
    int result = encrypt ? mbedtls_aes_setkey_enc(&ctx, key.data(), 128)
                         : mbedtls_aes_setkey_dec(&ctx, key.data(), 128);
    if (result == 0)
        result = mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                       length, iv, input, output);
    mbedtls_aes_free(&ctx);
    mbedtls_platform_zeroize(iv, sizeof(iv));
    return result == 0;
}

} // namespace desfire
