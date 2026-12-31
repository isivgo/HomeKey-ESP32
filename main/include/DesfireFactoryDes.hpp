#pragma once
#include <cstdint>
namespace desfire {
// Single legacy DES block, for factory-zero-key DESFire commissioning ONLY.
// This is not a general encryption API, and is never used for access or TLS.
void factoryDesBlock(const uint8_t key[8], bool encrypt, const uint8_t in[8], uint8_t out[8]);
}
