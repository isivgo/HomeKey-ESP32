#pragma once
#include "DesfireRegistry.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace desfire {

// This is an authentication result, not a local lock command.
enum class AccessReason { Verified, Revoked, InvalidTag, Unavailable, Failed };
struct AccessEvent {
    CardUid uid;
    std::string label;
    AccessReason reason;
    bool authenticated() const { return reason == AccessReason::Verified; }
};
inline const char* reasonName(AccessReason reason) {
    switch (reason) {
        case AccessReason::Verified: return "verified";
        case AccessReason::Revoked: return "revoked";
        case AccessReason::InvalidTag: return "invalid_tag";
        case AccessReason::Unavailable: return "unavailable";
        default: return "authentication_failed";
    }
}
// The dedicated channel uses an unambiguous single client-ID topic segment.
inline std::string accessTopic(std::string_view clientId) {
    if (clientId.empty() || clientId.size() > 64) return {};
    for (char c : clientId) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return {};
    }
    return std::string(clientId) + "/desfire/auth";
}
inline bool secureTransport(bool tls, bool insecure, bool hasCA,
                            bool passwordAuth, bool clientCertAuth) {
    return tls && !insecure && hasCA && (passwordAuth || clientCertAuth);
}
inline bool clockReady(int64_t epochSeconds) {
    return epochSeconds >= 1704067200LL;  // 2024-01-01; freshness is checked by receiver.
}

} // namespace desfire
