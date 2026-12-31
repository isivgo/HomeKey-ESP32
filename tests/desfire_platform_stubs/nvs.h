#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>
using nvs_handle_t = unsigned;
using esp_err_t = int;
constexpr int ESP_OK = 0, ESP_ERR_NVS_NOT_FOUND = -1, NVS_READWRITE = 1;
inline std::map<std::string,std::vector<uint8_t>> testNvsValues, testNvsPending;
inline bool testNvsFail = false;
inline unsigned testNvsWrites = 0;
inline int nvs_open(const char*, int, nvs_handle_t* out) { *out = 1; return ESP_OK; }
inline void nvs_close(nvs_handle_t) {}
inline int nvs_get_blob(nvs_handle_t, const char* name, void* out, std::size_t* size) {
    auto found = testNvsValues.find(name);
    if (found==testNvsValues.end()) return ESP_ERR_NVS_NOT_FOUND;
    const auto& bytes=found->second;
    if (out) {
        if (*size < bytes.size()) return -2;
        std::memcpy(out,bytes.data(),bytes.size());
    }
    *size=bytes.size(); return ESP_OK;
}
inline int nvs_set_blob(nvs_handle_t, const char* name, const void* input, std::size_t size) {
    ++testNvsWrites;
    if (testNvsFail) return -2;
    auto p = static_cast<const uint8_t*>(input);
    testNvsPending[name].assign(p,p+size);
    return ESP_OK;
}
inline int nvs_erase_key(nvs_handle_t, const char* name) {
    if(testNvsFail)return -2;
    testNvsPending[name]={}; return ESP_OK;
}
inline int nvs_commit(nvs_handle_t) {
    if(testNvsFail)return -2;
    for(const auto& item:testNvsPending) {
        if(item.second.empty())testNvsValues.erase(item.first);
        else testNvsValues[item.first]=item.second;
    }
    testNvsPending.clear();return ESP_OK;
}
