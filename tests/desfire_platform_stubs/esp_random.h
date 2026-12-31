#pragma once
#include "bootloader_random.h"
#include <cstddef>
#include <cstring>
// TEST ONLY: deterministic data to verify that entropy is requested inside
// the enabled boot window. This header is never part of firmware builds.
inline void esp_fill_random(void* out, std::size_t n) {
    assert(testEntropyEnabled);
    std::memset(out, 0x5a, n);
}
