#include "TlsRenewalPolicy.hpp"
#include <cassert>
#include <initializer_list>
using namespace tls_renewal;
int main() {
    assert(canStage(Phase::Idle));
    for (auto p : {Phase::Staged, Phase::Trial, Phase::Confirmed, Phase::Rollback}) {
        assert(!canStage(p));
        assert(blocksChanges(p));
        assert(!mustReboot(p, 99, 100));
        assert(mustReboot(p, 100, 100));
    }
    assert(!blocksChanges(Phase::Idle));
    assert(!mustReboot(Phase::Idle, 100, 100));
    assert(canConfirm(Phase::Trial, 99, 100));
    assert(!canConfirm(Phase::Trial, 100, 100));
    assert(!canConfirm(Phase::Staged, 99, 100));
    assert(!canConfirm(Phase::Rollback, 99, 100));
    assert(!canConfirm(Phase::Idle, 99, 100));
    assert(validLength(1) && validLength(kMaxPem));
    assert(!validLength(0) && !validLength(kMaxPem + 1));
}
