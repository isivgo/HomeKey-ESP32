#pragma once

#include <array>
#include <cstdint>

class INfcReader;

// Diagnostic only. Card-reported version bytes are not proof of authenticity,
// ownership or permission to unlock.
namespace desfire {

enum class ProbeStatus : uint8_t {
    NotIsoDep,
    TransportError,
    UnexpectedResponse,
    OtherProduct,
    Candidate
};

struct ProbeResult {
    ProbeStatus status = ProbeStatus::UnexpectedResponse;
    std::array<uint8_t, 7> hardware{};
    std::array<uint8_t, 7> software{};
};

// Called on the NFC polling task after unsuccessful HomeKey applet selection.
// This read-only probe never authenticates, writes, or emits a lock event.
ProbeResult probeVersion(INfcReader& reader, uint8_t sak);

} // namespace desfire
