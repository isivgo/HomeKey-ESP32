#include "DesfireVault.hpp"
#include "mbedtls/gcm.h"
namespace desfire {
bool vaultGcm(bool encrypt, const VaultKey& key, const VaultNonce& nonce,
              const uint8_t* aad, size_t aadLen, const uint8_t* input,
              size_t length, uint8_t* output, uint8_t* tag) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 256);
    if (rc == 0) {
        rc = encrypt ? mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
            length, nonce.data(), nonce.size(), aad, aadLen, input, output, 16, tag)
            : mbedtls_gcm_auth_decrypt(&ctx, length, nonce.data(), nonce.size(),
                aad, aadLen, tag, 16, input, output);
    }
    mbedtls_gcm_free(&ctx);
    if (rc != 0) wipe(output, length);
    return rc == 0;
}
}
