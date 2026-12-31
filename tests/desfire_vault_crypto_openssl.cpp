// Independent host implementation of the platform primitive; firmware uses mbedTLS.
#include "DesfireVault.hpp"
#include <openssl/evp.h>
#include <memory>
namespace desfire {
bool vaultGcm(bool encrypt, const VaultKey& key, const VaultNonce& nonce,
              const uint8_t* aad, size_t aadLen, const uint8_t* input,
              size_t length, uint8_t* output, uint8_t* tag) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, total = 0, finish = 0;
    bool ok = ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, encrypt)==1 &&
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr)==1 &&
        EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data(), encrypt)==1 &&
        EVP_CipherUpdate(ctx.get(), nullptr, &n, aad, static_cast<int>(aadLen))==1 &&
        EVP_CipherUpdate(ctx.get(), output, &total, input, static_cast<int>(length))==1;
    if (ok && !encrypt) ok = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,16,tag)==1;
    if (ok) ok = EVP_CipherFinal_ex(ctx.get(),output+total,&finish)==1 && size_t(total+finish)==length;
    if (ok && encrypt) ok = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,16,tag)==1;
    if (!ok) wipe(output,length);
    return ok;
}
}
