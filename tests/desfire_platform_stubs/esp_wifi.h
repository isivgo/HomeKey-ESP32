#pragma once
enum wifi_mode_t { WIFI_MODE_NULL };
constexpr int ESP_ERR_WIFI_NOT_INIT = -20;
inline int esp_wifi_get_mode(wifi_mode_t*) { return ESP_ERR_WIFI_NOT_INIT; }
