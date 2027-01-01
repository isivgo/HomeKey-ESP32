#pragma once
#include <cstddef>
#include <cstdint>

namespace tls_renewal {
constexpr size_t kMaxPem = 6144;
constexpr int64_t kTrialUs = 180LL * 1000000;
constexpr int64_t kRebootUs = 2000000;
enum class Phase { Idle, Staged, Trial, Confirmed, Rollback };

constexpr bool canStage(Phase p) { return p == Phase::Idle; }
constexpr bool canConfirm(Phase p, int64_t now, int64_t deadline) {
    return p == Phase::Trial && now < deadline;
}
constexpr bool mustReboot(Phase p, int64_t now, int64_t deadline) {
    return (p == Phase::Staged || p == Phase::Trial || p == Phase::Rollback || p == Phase::Confirmed) && now >= deadline;
}
constexpr bool blocksChanges(Phase p) { return p != Phase::Idle; }
constexpr bool validLength(size_t n) { return n > 0 && n <= kMaxPem; }
}
