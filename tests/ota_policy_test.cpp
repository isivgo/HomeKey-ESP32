#include "OtaPolicy.hpp"
#include <cassert>
#include <iostream>
using namespace ota_policy;
int main() {
    assert(kind("/ota/upload?skipReboot=true") == Kind::Firmware);
    assert(kind("/ota/littlefs?skipReboot=false") == Kind::LittleFS);
    for (auto v : {"/ota/other", "/ota/littlefs-extra", "/ota/upload/", "/ota//upload", "/ota", "/ota/LittleFS"}) assert(kind(v) == Kind::Invalid);
    assert(sizeOk(Kind::Firmware, 0x1ba780, 0x1e0000));
    assert(!sizeOk(Kind::Firmware, 0x400000, 0x1e0000)); // factory
    assert(!sizeOk(Kind::Firmware, 287, 0x1e0000));
    assert(sizeOk(Kind::Firmware, 0x1e0000, 0x1e0000));
    assert(!sizeOk(Kind::Invalid, 1, 1));
    assert(!sizeOk(Kind::Firmware, 300, 0));
    assert(sizeOk(Kind::LittleFS, 0x20000, 0x20000));
    assert(!sizeOk(Kind::LittleFS, 0x1ffff, 0x20000));
    assert(!sizeOk(Kind::LittleFS, 0x20001, 0x20000));
    assert(!sizeOk(Kind::LittleFS, 0, 0x20000));
    assert(!expired(0, 0, kIdleUs-1));
    assert(expired(0, 0, kIdleUs));
    assert(!expired(0, kTotalUs-1, kTotalUs-1));
    assert(expired(0, kTotalUs-1, kTotalUs));
    assert(expired(20, 20, 19));
    assert(expired(20, 19, 21));
    std::cout << "OTA route, destination capacity, full filesystem size and bounded receive policy passed\n";
}
