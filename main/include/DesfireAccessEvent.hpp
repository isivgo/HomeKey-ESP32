#pragma once
#include "DesfireRegistry.hpp"
#include <cstdint>
#include <string>
#include <string_view>

namespace desfire {

// This is an authentication result, not a local lock command.
inline constexpr int kAccessSchema = 2;
inline constexpr int64_t kAccessClaimUs = 5LL * 1000000;
using AccessId = std::array<uint8_t,16>;
enum class AccessReason { Verified, Revoked, InvalidTag, Unavailable, Failed, UnknownCard };
struct AccessEvent {
    CardUid uid;
    std::string label;
    AccessReason reason;
    AccessId id{};
    int64_t issuedAt = 0;
    bool authenticated() const { return reason == AccessReason::Verified; }
};
inline const char* reasonName(AccessReason reason) {
    switch (reason) {
        case AccessReason::Verified: return "verified";
        case AccessReason::Revoked: return "revoked";
        case AccessReason::InvalidTag: return "invalid_tag";
        case AccessReason::Unavailable: return "unavailable";
        case AccessReason::UnknownCard: return "unknown_card";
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
