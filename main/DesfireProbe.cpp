#include "DesfireProbe.hpp"
#include "NfcReader.hpp"

#include <algorithm>
#include <cstddef>
#include <vector>

namespace desfire {
namespace {

constexpr uint32_t kTimeoutMs = 150;
constexpr uint8_t kIsoDepBit = 0x20;
const std::vector<uint8_t> kGetVersion{0x90, 0x60, 0x00, 0x00, 0x00};
const std::vector<uint8_t> kAdditionalFrame{0x90, 0xAF, 0x00, 0x00, 0x00};

bool matchesFrame(const std::vector<uint8_t>& frame, std::size_t payloadSize,
                  uint8_t status) {
    return frame.size() == payloadSize + 2 &&
           frame[payloadSize] == 0x91 && frame[payloadSize + 1] == status;
}

} // namespace

ProbeResult probeVersion(INfcReader& reader, uint8_t sak) {
    ProbeResult result;
    if ((sak & kIsoDepBit) == 0) {
        result.status = ProbeStatus::NotIsoDep;
        return result;
    }

    std::vector<uint8_t> response;
    const auto exchange = [&](const std::vector<uint8_t>& command) {
        response.clear();
        if (!reader.exchangeApdu(command, response, kTimeoutMs)) {
            result.status = ProbeStatus::TransportError;
            return false;
        }
        return true;
    };

    // DESFire GetVersion hardware and software frames each contain seven
    // data bytes and status 91AF (one more application-level frame).
    if (!exchange(kGetVersion) || !matchesFrame(response, 7, 0xAF)) {
        return result;
    }
    std::copy_n(response.begin(), result.hardware.size(), result.hardware.begin());

    // NXP native DESFire/DUOX product type. The type byte is unauthenticated.
    // DUOX (hardware major A0) is outside the initial DESFire scope.
    if (result.hardware[0] != 0x04 || result.hardware[1] != 0x01 ||
        result.hardware[3] == 0xA0) {
        result.status = ProbeStatus::OtherProduct;
        return result;
    }
    if (!exchange(kAdditionalFrame) || !matchesFrame(response, 7, 0xAF)) {
        return result;
    }
    std::copy_n(response.begin(), result.software.size(), result.software.begin());
    if (result.software[0] != 0x04 || result.software[1] != 0x01) {
        result.status = ProbeStatus::OtherProduct;
        return result;
    }

    // Consume the production-information frame; we deliberately do not
    // expose its serial number or other manufacturing data. Restrict this
    // first probe to the common 14-byte frame; other formats remain unknown.
    if (!exchange(kAdditionalFrame) || !matchesFrame(response, 14, 0x00)) {
        return result;
    }
    result.status = ProbeStatus::Candidate;
    return result;
}

} // namespace desfire
