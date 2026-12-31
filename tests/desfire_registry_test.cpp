#include "DesfireRegistry.hpp"
#include <cassert>
#include <cstring>
#include <iostream>

using namespace desfire;

Credential makeCard(uint8_t n, bool persistent = true) {
    Credential c;
    c.uid = {0x04, 1, 2, 3, 4, 5, n};
    c.aid = {1, 2, 3};
    c.keyNo = 0;
    for (std::size_t i = 0; i < c.key.size(); ++i)
        c.key[i] = uint8_t(n + i);
    std::strcpy(c.label.data(), "Test card");
    c.persistent = persistent;
    return c;
}

int main() {
    Registry registry;
    const auto ok = [](const Registry&) { return true; };
    const auto fail = [](const Registry&) { return false; };
    auto card = makeCard(1);
    auto other = makeCard(2, false);
    assert(registry.canStage(card));
    assert(registry.addVerified(card, fail) == RegistryResult::StorageError);
    assert(registry.entries().empty());
    assert(registry.addVerified(card, ok) == RegistryResult::Ok);
    assert(registry.find(card.uid) && !registry.find(card.uid)->revoked);
    assert(registry.addVerified(card, ok) == RegistryResult::Duplicate);
    auto duplicateKey = makeCard(3);
    duplicateKey.key = card.key;
    assert(!registry.canStage(duplicateKey));
    assert(registry.addVerified(duplicateKey, ok) == RegistryResult::Duplicate);
    auto invalid = makeCard(4);
    invalid.key.fill(0xAA);
    assert(!registry.canStage(invalid));
    assert(registry.addVerified(invalid, ok) == RegistryResult::Invalid);
    invalid = makeCard(4);
    invalid.aid = {};
    assert(!registry.canStage(invalid));
    invalid = makeCard(4);
    invalid.label.fill('x');
    assert(!registry.canStage(invalid));
    assert(registry.addVerified(other, ok) == RegistryResult::Ok);
    assert(registry.entries().size() == 2);
    auto blob = registry.encode();
    Registry restored;
    assert(restored.decode(blob) && restored.entries().size() == 1);
    assert(restored.find(card.uid)->key == card.key);
    assert(!restored.find(other.uid)); // RAM-only cards never serialized
    auto bad = blob;
    bad[0] = 2; assert(!restored.decode(bad));
    bad = blob; bad.pop_back(); assert(!restored.decode(bad));
    bad = blob; bad[1] = 17; assert(!restored.decode(bad));
    bad = blob; bad.back() = 2; assert(!restored.decode(bad));
    bad = blob; bad[1] = 2; bad.insert(bad.end(), blob.begin()+2, blob.end());
    assert(!restored.decode(bad));
    assert(restored.entries().size() == 1); // decode failure must not mutate
    assert(registry.revoke(card.uid, fail) == RegistryResult::StorageError);
    assert(!registry.find(card.uid)->revoked);
    assert(registry.revoke(card.uid, ok) == RegistryResult::Ok);
    assert(registry.find(card.uid)->revoked);
    assert(registry.find(card.uid)->key == AesKey{});
    blob = registry.encode();
    assert(restored.decode(blob) && restored.find(card.uid)->revoked);
    assert(restored.find(card.uid)->key == AesKey{});
    auto newCard = makeCard(5, false); newCard.uid = card.uid;
    assert(registry.addVerified(newCard, ok) == RegistryResult::Duplicate);
    newCard.persistent = true;
    assert(registry.addVerified(newCard, ok) == RegistryResult::Ok);
    assert(!registry.find(card.uid)->revoked);
    assert(registry.revoke(makeCard(99).uid, ok) == RegistryResult::NotFound);
    uint8_t out[2]{};
    assert(decodeHex("12aB", out, 2) && out[0] == 0x12 && out[1] == 0xab);
    assert(!decodeHex("12XZ", out, 2) && out[0] == 0x12 && out[1] == 0xab);
    assert(!decodeHex("112233", out, 2));
    assert(!validLabel("   ") && !validLabel("bad\nname") && validLabel("Isi"));
    Registry full;
    for (uint8_t i = 1; i <= 16; ++i) assert(full.addVerified(makeCard(i), ok) == RegistryResult::Ok);
    assert(!full.canStage(makeCard(17)));
    assert(full.addVerified(makeCard(17), ok) == RegistryResult::Full);
    assert(full.revoke(makeCard(1).uid, ok) == RegistryResult::Ok);
    auto replacement = makeCard(17); replacement.uid = makeCard(1).uid;
    assert(full.addVerified(replacement, ok) == RegistryResult::Ok);
    assert(full.entries().size() == kMaxCards);
    wipe(blob.data(), blob.size());
    wipe(bad.data(), bad.size());
    std::cout << "DESFire credential registry checks passed\n";
}
