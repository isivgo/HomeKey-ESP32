#pragma once
#include <cassert>
inline bool testEntropyEnabled = false;
inline void bootloader_random_enable() { assert(!testEntropyEnabled); testEntropyEnabled = true; }
inline void bootloader_random_disable() { assert(testEntropyEnabled); testEntropyEnabled = false; }
