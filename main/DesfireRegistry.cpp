#include "DesfireRegistry.hpp"

#include <algorithm>
#include <cstring>

namespace desfire {
namespace {

constexpr uint8_t kFormatVersion = 1;
constexpr std::size_t kRecordSize = 7 + 3 + 1 + 16 + kLabelBytes + 1 + 1;
bool blank(const AesKey& key) {
    return std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0; });
}
bool equalKey(const AesKey& a, const AesKey& b) {
    uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}
int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

} // namespace

void wipe(void* data, std::size_t length) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
    while (length--) *p++ = 0;
}

bool validKey(const AesKey& key) {
    return !std::all_of(key.begin(), key.end(), [&](uint8_t b) { return b == key.front(); });
}
bool validLabel(std::string_view label) {
    if (label.empty() || label.size() > kLabelBytes) return false;
    bool visible = false;
    for (unsigned char c : label) {
        if (c < 0x20 || c == 0x7f) return false;
        visible |= c != ' ';
    }
    return visible;
}
bool validUid(const CardUid& uid) {
    return std::any_of(uid.begin(), uid.end(), [](uint8_t b) { return b != 0; });
}
bool decodeHex(std::string_view text, uint8_t* output, std::size_t length) {
    if (!output || text.size() != length * 2) return false;
    for (std::size_t i = 0; i < length; ++i) {
        if (nibble(text[i * 2]) < 0 || nibble(text[i * 2 + 1]) < 0) return false;
    }
    for (std::size_t i = 0; i < length; ++i)
        output[i] = uint8_t((nibble(text[i * 2]) << 4) | nibble(text[i * 2 + 1]));
    return true;
}

const Credential* Registry::find(const CardUid& uid) const {
    const auto it = std::find_if(entries_.begin(), entries_.end(),
                                 [&](const Credential& c) { return c.uid == uid; });
    return it == entries_.end() ? nullptr : &*it;
}

bool Registry::validRecord(const Credential& c) const {
    if (c.label.back() != 0 || !validLabel(c.name()) || !validUid(c.uid) ||
        c.aid == ApplicationId{} || c.keyNo > 13) return false;
    return c.revoked ? blank(c.key) : validKey(c.key);
}

bool Registry::canStage(const Credential& c) const {
    if (c.label.back() != 0 || !validLabel(c.name()) || c.aid == ApplicationId{} ||
        c.keyNo > 13 || c.revoked || !validKey(c.key)) return false;
    for (const auto& entry : entries_)
        if (!entry.revoked && equalKey(c.key, entry.key)) return false;
    return entries_.size() < kMaxCards ||
        std::any_of(entries_.begin(), entries_.end(), [](const Credential& e) { return e.revoked; });
}

RegistryResult Registry::addVerified(const Credential& c, const Commit& commit) {
    if (!validRecord(c) || c.revoked) return RegistryResult::Invalid;
    const auto* old = find(c.uid);
    if (old && (!old->revoked || (old->persistent && !c.persistent)))
        return RegistryResult::Duplicate;
    for (const auto& entry : entries_)
        if (!entry.revoked && equalKey(c.key, entry.key)) return RegistryResult::Duplicate;
    if (!old && entries_.size() >= kMaxCards) return RegistryResult::Full;
    Registry next = *this;
    // Allocate before inserting so a reallocation never leaves stale key bytes
    // in the old allocation (Credential destructor wipes each copy).
    next.entries_.reserve(kMaxCards);
    if (old) {
        for (auto& entry : next.entries_)
            if (entry.uid == c.uid) { entry = c; break; }
    } else {
        next.entries_.push_back(c);
    }
    if (!commit(next)) return RegistryResult::StorageError;
    entries_.swap(next.entries_);
    return RegistryResult::Ok;
}

RegistryResult Registry::revoke(const CardUid& uid, const Commit& commit) {
    const auto* old = find(uid);
    if (!old) return RegistryResult::NotFound;
    if (old->revoked) return RegistryResult::Ok;
    Registry next = *this;
    for (auto& entry : next.entries_) {
        if (entry.uid == uid) {
            wipe(entry.key.data(), entry.key.size());
            entry.revoked = true;
            break;
        }
    }
    if (!commit(next)) return RegistryResult::StorageError;
    entries_.swap(next.entries_);
    return RegistryResult::Ok;
}

std::vector<uint8_t> Registry::encode() const {
    std::vector<uint8_t> blob;
    blob.reserve(2 + kMaxCards * kRecordSize);
    blob.push_back(kFormatVersion);
    blob.push_back(0);
    for (const auto& c : entries_) {
        if (!c.persistent) continue;
        ++blob[1];
        blob.insert(blob.end(), c.uid.begin(), c.uid.end());
        blob.insert(blob.end(), c.aid.begin(), c.aid.end());
        blob.push_back(c.keyNo);
        blob.insert(blob.end(), c.key.begin(), c.key.end());
        blob.insert(blob.end(), c.label.begin(), c.label.end());
        blob.push_back(c.revoked ? 1 : 0);
    }
    return blob;
}

bool Registry::decode(const std::vector<uint8_t>& blob) {
    if (blob.size() < 2 || blob[0] != kFormatVersion || blob[1] > kMaxCards ||
        blob.size() != 2 + blob[1] * kRecordSize) return false;
    Registry next;
    next.entries_.reserve(kMaxCards);
    std::size_t pos = 2;
    for (uint8_t i = 0; i < blob[1]; ++i) {
        Credential c;
        std::copy_n(blob.begin() + pos, c.uid.size(), c.uid.begin()); pos += c.uid.size();
        std::copy_n(blob.begin() + pos, c.aid.size(), c.aid.begin()); pos += c.aid.size();
        c.keyNo = blob[pos++];
        std::copy_n(blob.begin() + pos, c.key.size(), c.key.begin()); pos += c.key.size();
        std::copy_n(blob.begin() + pos, c.label.size(), c.label.begin()); pos += c.label.size();
        if (blob[pos] > 1) return false;
        c.revoked = blob[pos++] == 1;
        c.persistent = true;
        if (!next.validRecord(c) || next.find(c.uid)) return false;
        if (!c.revoked) {
            for (const auto& entry : next.entries_)
                if (!entry.revoked && equalKey(c.key, entry.key)) return false;
        }
        next.entries_.push_back(c);
    }
    entries_.swap(next.entries_);
    return true;
}

} // namespace desfire
