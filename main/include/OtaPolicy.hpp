#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace ota_policy {
enum class Kind { Invalid, Firmware, LittleFS };
inline Kind kind(std::string_view uri) {
    const auto path = uri.substr(0, uri.find('?'));
    if (path == "/ota/upload") return Kind::Firmware;
    if (path == "/ota/littlefs") return Kind::LittleFS;
    return Kind::Invalid;
}
// LittleFS replaces the whole single partition; a short image is not valid.
inline bool sizeOk(Kind k, std::size_t length, std::size_t capacity) {
    if (!capacity || !length || length > capacity) return false;
    if (k == Kind::Firmware) return length >= 288; // image + first segment + app descriptor
    return k == Kind::LittleFS && length == capacity;
}
inline constexpr int64_t kIdleUs = 20LL * 1000000;
inline constexpr int64_t kTotalUs = 5LL * 60 * 1000000;
inline bool expired(int64_t start, int64_t last, int64_t now) {
    return now < start || now < last || last < start ||
        now - last >= kIdleUs || now - start >= kTotalUs;
}
}
