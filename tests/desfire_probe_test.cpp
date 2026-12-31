#include "DesfireProbe.hpp"
#include "NfcReader.hpp"

#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <vector>

using Bytes = std::vector<uint8_t>;

class MockReader final : public INfcReader {
public:
    std::vector<Bytes> replies;
    std::vector<Bytes> commands;
    bool init() override { return true; }
    void stop() override {}
    bool isConnected() const override { return true; }
    uint8_t getFwMajor() const override { return 1; }
    uint8_t getFwMinor() const override { return 0; }
    bool beginDiscovery() override { return true; }
    bool pollForTag(Bytes&, std::array<uint8_t, 2>&, uint8_t&, uint32_t) override { return false; }
    bool isTagStillPresent() override { return true; }
    void releaseTag() override {}
    void endDiscovery() override {}
    bool healthCheck() override { return true; }
    bool updateECP() override { return true; }
    bool exchangeApdu(const Bytes& send, Bytes& recv, uint32_t timeout) override {
        const auto i = commands.size();
        commands.push_back(send);
        assert(timeout == 150);
        if (i >= replies.size()) return false;
        recv = replies[i];
        return true;
    }
};

int main() {
    using desfire::ProbeStatus;
    const Bytes getVersion{0x90, 0x60, 0, 0, 0};
    const Bytes next{0x90, 0xAF, 0, 0, 0};
    const Bytes hw{0x04, 0x01, 0x01, 0x33, 0, 0x18, 0x05, 0x91, 0xAF};
    const Bytes sw = hw;
    Bytes production(14, 0);
    production.insert(production.end(), {0x91, 0x00});
    auto run = [&](uint8_t sak, std::vector<Bytes> replies, ProbeStatus status,
                   std::size_t expectedCalls) {
        MockReader reader;
        reader.replies = replies;
        const auto result = desfire::probeVersion(reader, sak);
        assert(result.status == status);
        assert(reader.commands.size() == expectedCalls);
        if (expectedCalls > 0) assert(reader.commands[0] == getVersion);
        for (std::size_t i = 1; i < expectedCalls; ++i) {
            assert(reader.commands[i] == next);
        }
        return result;
    };
    run(0x08, {}, ProbeStatus::NotIsoDep, 0); // MIFARE Classic style SAK
    run(0x00, {}, ProbeStatus::NotIsoDep, 0);
    const auto candidate = run(0x20, {hw, sw, production}, ProbeStatus::Candidate, 3);
    assert(candidate.hardware[3] == 0x33 && candidate.software[5] == 0x18);
    run(0x20, {}, ProbeStatus::TransportError, 1);
    run(0x20, {hw}, ProbeStatus::TransportError, 2);
    run(0x20, {hw, sw}, ProbeStatus::TransportError, 3);
    run(0x20, {{0x6A, 0x82}}, ProbeStatus::UnexpectedResponse, 1);
    run(0x20, {{0x91, 0xAF}}, ProbeStatus::UnexpectedResponse, 1);
    run(0x20, {hw, {0x91, 0xAF}}, ProbeStatus::UnexpectedResponse, 2);
    run(0x20, {hw, sw, {0x91, 0x00}}, ProbeStatus::UnexpectedResponse, 3);
    auto wrongVendor = hw; wrongVendor[0] = 0x01;
    run(0x20, {wrongVendor}, ProbeStatus::OtherProduct, 1);
    auto ntag = hw; ntag[1] = 0x04;
    run(0x20, {ntag}, ProbeStatus::OtherProduct, 1);
    auto duox = hw; duox[3] = 0xA0;
    run(0x20, {duox}, ProbeStatus::OtherProduct, 1);
    auto badStatus = hw; badStatus.back() = 0x00;
    run(0x20, {badStatus}, ProbeStatus::UnexpectedResponse, 1);
    run(0x20, {hw, ntag}, ProbeStatus::OtherProduct, 2);
    auto extraFrame = production; extraFrame.back() = 0xAF;
    run(0x20, {hw, sw, extraFrame}, ProbeStatus::UnexpectedResponse, 3);
    std::cout << "16 DESFire diagnostic probe checks passed\n";
}
