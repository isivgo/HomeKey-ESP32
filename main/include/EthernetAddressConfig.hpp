#pragma once

#include <cstdint>
#include <string_view>

namespace ethernet_ipv4 {

// Addresses are stored in network-readable order (first octet in high bits).
inline bool parse(std::string_view text, uint32_t& result) {
    uint32_t value = 0;
    for (unsigned part = 0; part < 4; ++part) {
        if (text.empty()) return false;
        unsigned digits = 0, octet = 0;
        while (!text.empty() && text.front() >= '0' && text.front() <= '9') {
            if (++digits > 3) return false;
            octet = octet * 10 + unsigned(text.front() - '0');
            text.remove_prefix(1);
        }
        if (!digits || octet > 255) return false;
        value = (value << 8) | octet;
        if (part != 3) {
            if (text.empty() || text.front() != '.') return false;
            text.remove_prefix(1);
        }
    }
    if (!text.empty()) return false;
    result = value;
    return true;
}

struct Addresses {
    uint32_t ip = 0, subnet = 0, gateway = 0, dns1 = 0, dns2 = 0;
};

inline bool unicast(uint32_t address) {
    const unsigned first = address >> 24;
    return first > 0 && first != 127 && first < 224;
}

inline bool usableHost(uint32_t address, uint32_t mask) {
    const uint32_t host = address & ~mask;
    return unicast(address) && host != 0 && host != ~mask;
}

// Return a user-facing error without modifying output on failure.
// A zero prefix, /31 and /32 are deliberately unsupported for this LAN UI.
inline const char* validate(std::string_view ip, std::string_view subnet,
                            std::string_view gateway, std::string_view dns1,
                            std::string_view dns2, Addresses& output) {
    Addresses a;
    if (!parse(subnet, a.subnet) || !a.subnet ||
        uint32_t(~a.subnet) < 3 || ((~a.subnet) & ((~a.subnet) + 1u)))
        return "Invalid Ethernet subnet mask (use /1 through /30).";
    if (!parse(ip, a.ip) || !usableHost(a.ip, a.subnet))
        return "Invalid Ethernet IPv4 host address.";
    if (!parse(gateway, a.gateway) || !usableHost(a.gateway, a.subnet) ||
        a.gateway == a.ip || (a.gateway & a.subnet) != (a.ip & a.subnet))
        return "Ethernet gateway must be a different host on the same subnet.";
    if (!parse(dns1, a.dns1) || !unicast(a.dns1))
        return "Invalid primary Ethernet DNS server.";
    if (!dns2.empty() && (!parse(dns2, a.dns2) || !unicast(a.dns2)))
        return "Invalid secondary Ethernet DNS server.";
    output = a;
    return nullptr;
}

} // namespace ethernet_ipv4
