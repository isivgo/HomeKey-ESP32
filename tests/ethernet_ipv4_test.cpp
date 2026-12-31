#include "EthernetAddressConfig.hpp"
#include <cassert>
#include <iostream>

using namespace ethernet_ipv4;

int main() {
    Addresses a;
    uint32_t parsed = 0;
    assert(parse("192.168.22.132", parsed) && parsed == 0xC0A81684u);
    for (auto invalid : {"", "192.168.22", "192.168.22.256", "192.168.22.1.",
                         " 192.168.22.1", "192.168.22.-1", "192.168.22.0001"})
        assert(!parse(invalid, parsed));
    assert(!validate("192.168.22.132", "255.255.255.0", "192.168.22.1",
                     "192.168.22.1", "", a));
    assert(a.ip == 0xC0A81684u && a.dns2 == 0);
    assert(!validate("10.0.0.2", "255.255.255.252", "10.0.0.1",
                     "1.1.1.1", "8.8.8.8", a));
    for (auto invalid : {"0.0.0.0", "255.0.255.0", "255.255.255.255",
                         "255.255.255.254", "255.255.255.1"})
        assert(validate("192.168.22.132", invalid, "192.168.22.1", "1.1.1.1", "", a));
    for (auto invalid : {"192.168.22.0", "192.168.22.255", "127.0.0.1",
                         "224.1.2.3", "0.1.2.3"})
        assert(validate(invalid, "255.255.255.0", "192.168.22.1", "1.1.1.1", "", a));
    for (auto invalid : {"192.168.23.1", "192.168.22.132", "192.168.22.0", ""})
        assert(validate("192.168.22.132", "255.255.255.0", invalid, "1.1.1.1", "", a));
    for (auto invalid : {"", "0.0.0.0", "255.255.255.255", "127.0.0.1"})
        assert(validate("192.168.22.132", "255.255.255.0", "192.168.22.1", invalid, "", a));
    assert(validate("192.168.22.132", "255.255.255.0", "192.168.22.1", "1.1.1.1", "bad", a));
    std::cout << "Ethernet IPv4 validation passed\n";
}
