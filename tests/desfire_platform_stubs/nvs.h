#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>
using nvs_handle_t = unsigned;
using esp_err_t = int;
constexpr int ESP_OK = 0, ESP_ERR_NVS_NOT_FOUND = -1, NVS_READWRITE = 1;
inline std::vector<uint8_t> testNvsBlob, testNvsPending;
inline bool testNvsFail = false;
inline unsigned testNvsWrites = 0;
inline int nvs_open(const char*, int, nvs_handle_t* out) { *out = 1; return ESP_OK; }
inline void nvs_close(nvs_handle_t) {}
inline int nvs_get_blob(nvs_handle_t, const char*, void* out, std::size_t* size) {
    if (testNvsBlob.empty()) return ESP_ERR_NVS_NOT_FOUND;
    if (out) {
        if (*size < testNvsBlob.size()) return -2;
        std::memcpy(out, testNvsBlob.data(), testNvsBlob.size());
    }
    *size = testNvsBlob.size(); return ESP_OK;
}
inline int nvs_set_blob(nvs_handle_t, const char*, const void* input, std::size_t size) {
    ++testNvsWrites;
    if (testNvsFail) return -2;
    auto p = static_cast<const uint8_t*>(input);
    testNvsPending.assign(p, p + size);
    return ESP_OK;
}
inline int nvs_commit(nvs_handle_t) { testNvsBlob = testNvsPending; return ESP_OK; }
