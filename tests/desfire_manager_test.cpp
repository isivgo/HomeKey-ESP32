// Test-only platform doubles; the real ESP-IDF RNG/NVS must be bench tested.
#include "DesfireManager.hpp"
#include "DesfireAuthMbedtls.hpp"
#include "NfcReader.hpp"
#include "bootloader_random.h"
#include "esp_timer.h"
#include "desfire_provision_fixture.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <cassert>
#include <cstring>
#include <iostream>
#include <memory>

using namespace desfire;
using Bytes = std::vector<uint8_t>;

static const std::array<uint8_t,16> rndA{0xb9,0x8f,0x4c,0x50,0xcf,0x1c,0x2e,0x08,0x4f,0xd1,0x50,0xe3,0x39,0x92,0xb0,0x48};
static const std::array<uint8_t,16> rndB{0x91,0x51,0x79,0x75,0x19,0x0d,0xce,0xa6,0x10,0x49,0x48,0xef,0xa3,0x08,0x5c,0x1b};

// Replace only the ESP-specific crypto adapter with a fixture. The real
// protocol engine and Manager run unchanged.
static bool aes(const AesKey& key, bool encrypt, const uint8_t* input,
                std::size_t length, uint8_t* output) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    uint8_t iv[16]{};
    int n = 0, f = 0;
    return ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_128_cbc(), nullptr,
                                   key.data(), iv, encrypt) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1 &&
        EVP_CipherUpdate(ctx.get(), output, &n, input, static_cast<int>(length)) == 1 &&
        EVP_CipherFinal_ex(ctx.get(), output + n, &f) == 1 &&
        n + f == static_cast<int>(length);
}

bool MbedtlsAuthCrypto::random(uint8_t* output, std::size_t length) {
    assert(drbg_.seeded && (length == 8 || length == rndA.size()));
    std::copy_n(rndA.begin(),length,output);
    return true;
}
bool MbedtlsAuthCrypto::cbc(const AesKey& key, bool encrypt, const uint8_t* input,
                            std::size_t length, uint8_t* output) {
    return aes(key, encrypt, input, length, output);
}

bool MbedtlsAuthCrypto::block(bool aesMode, const AesKey& key, bool encrypt,
                               const uint8_t* in, uint8_t* out) {
    if(!aesMode)factoryDesBlock(key.data(),encrypt,in,out);
    else cryptBlock(true,key,encrypt,in,out);
    return true;
}
struct Reader : INfcReader {
    Credential card;
    unsigned calls = 0;
    bool reject = false;
    explicit Reader(Credential c) : card(c) {}
    bool exchangeApdu(const Bytes& in, Bytes& out, uint32_t) override {
        ++calls;
        if (in[1] == 0x5a) {
            assert(in == Bytes({0x90,0x5a,0,0,3,card.aid[0],card.aid[1],card.aid[2],0}));
            out = {0x91,0};
        } else if (in[1] == 0x71) {
            assert(in == Bytes({0x90,0x71,0,0,2,card.keyNo,0,0}));
            if (reject) { out = {0x91,0xae}; return true; }
            out.resize(16);
            assert(aes(card.key,true,rndB.data(),16,out.data()));
            out.push_back(0x91); out.push_back(0xaf);
        } else if (in[1] == 0xaf) {
            assert(in.size() == 38);
            uint8_t plain[32]{};
            assert(aes(card.key,false,in.data()+5,32,plain));
            assert(std::equal(rndA.begin(),rndA.end(),plain));
            for (std::size_t i=0;i<16;++i) assert(plain[16+i] == rndB[(i+1)%16]);
            std::fill(std::begin(plain), std::end(plain), 0);
            for (std::size_t i=0;i<16;++i) plain[4+i]=rndA[(i+1)%16];
            out.resize(32);
            assert(aes(card.key,true,plain,32,out.data()));
            out.push_back(0x91); out.push_back(0);
        } else { assert(false); }
        return true;
    }
    bool init() override { return true; }
    void stop() override {}
    bool isConnected() const override { return true; }
    uint8_t getFwMajor() const override { return 0; }
    uint8_t getFwMinor() const override { return 0; }
    bool beginDiscovery() override { return true; }
    bool pollForTag(Bytes&, std::array<uint8_t,2>&, uint8_t&, uint32_t) override { return false; }
    bool isTagStillPresent() override { return true; }
    void releaseTag() override {}
    void endDiscovery() override {}
    bool healthCheck() override { return true; }
    bool updateECP() override { return true; }
};

Credential makeCard(uint8_t n, bool persistent = false) {
    Credential c;
    c.uid = {4,1,2,3,4,5,n}; c.aid = {1,2,3}; c.persistent = persistent;
    for (unsigned i=0;i<c.key.size();++i) c.key[i] = uint8_t(n+i);
    std::strcpy(c.label.data(),"Test");
    return c;
}
Bytes bytes(const Credential& c) { return Bytes(c.uid.begin(),c.uid.end()); }

int main(int argc, char** argv) {
    auto& manager = Manager::instance();
    if (argc>1 && std::string(argv[1])=="claim") {
        manager.begin();
        std::vector<AccessEvent> events;
        bool sinkReady=true;
        manager.setEventSink([&](const AccessEvent& event){events.push_back(event);return sinkReady;});
        VaultKey vault{};for(size_t i=0;i<vault.size();++i)vault[i]=uint8_t(i+1);
        assert(manager.createVault(vault,false)==nullptr && manager.autoUnlockVault(vault)==nullptr);
        const auto card=makeCard(1,true), unknown=makeCard(2,true), volatileCard=makeCard(3);
        Reader reader(card), unknownReader(unknown), ramReader(volatileCard);
        assert(manager.stage(card)==nullptr && manager.handle(reader,bytes(card),0x20,true) && events.empty());
        // Forged nonce cannot redeem a result before a real scan.
        assert(!manager.claimAccess(AccessId{},card.uid));
        auto tap=[&](){assert(manager.handle(reader,bytes(card),0x20,true));return events.back();};
        auto event=tap();assert(event.authenticated() && event.issuedAt>=1704067200LL && validKey(event.id));
        auto wrongId=event.id;wrongId[0]^=1;
        assert(!manager.claimAccess(wrongId,event.uid));assert(!manager.claimAccess(event.id,unknown.uid));
        auto claimed=manager.claimAccess(event.id,event.uid);
        assert(claimed && claimed->authenticated() && claimed->label=="Test" && claimed->issuedAt==event.issuedAt);
        assert(!manager.claimAccess(event.id,event.uid)); // replay, even after response loss
        auto stale=tap();testClockUs+=kAccessClaimUs;
        assert(!manager.claimAccess(stale.id,stale.uid));
        auto earlier=tap(), latest=tap();assert(earlier.id!=latest.id);
        assert(!manager.claimAccess(earlier.id,earlier.uid));assert(manager.claimAccess(latest.id,latest.uid));
        event=tap();assert(manager.handle(unknownReader,bytes(unknown),0x20,true));
        const auto unknownEvent=events.back();assert(unknownEvent.reason==AccessReason::UnknownCard && !unknownEvent.authenticated() && unknownReader.calls==0);
        assert(!manager.claimAccess(event.id,event.uid));claimed=manager.claimAccess(unknownEvent.id,unknown.uid);
        assert(claimed && !claimed->authenticated());assert(!manager.claimAccess(unknownEvent.id,unknown.uid));
        reader.reject=true;event=tap();assert(!event.authenticated());claimed=manager.claimAccess(event.id,card.uid);assert(claimed&&!claimed->authenticated());reader.reject=false;
        sinkReady=false;event=tap();assert(!manager.claimAccess(event.id,event.uid));sinkReady=true;
        event=tap();assert(manager.setMqttEnabled(false)==nullptr);assert(!manager.claimAccess(event.id,event.uid));
        assert(manager.setMqttEnabled(true)==nullptr);assert(!manager.claimAccess(event.id,event.uid));
        // OTA maintenance invalidates pending grants without forcing manual recovery.
        event=tap();manager.lockVault(false);assert(!manager.claimAccess(event.id,event.uid));
        assert(!manager.snapshot().autoPaused && !manager.snapshot().vaultUnlocked);
        assert(manager.autoUnlockVault(vault)==nullptr);
        assert(!manager.claimAccess(event.id,event.uid));
        // Explicit operator pause survives the same maintenance operation.
        event=tap();manager.lockVault();manager.lockVault(false);
        assert(manager.snapshot().autoPaused && manager.autoUnlockVault(vault)!=nullptr);
        assert(!manager.claimAccess(event.id,event.uid));
        assert(manager.unlockVault(vault)==nullptr && manager.setMqttEnabled(true)==nullptr);
        assert(!manager.claimAccess(event.id,event.uid));
        event=tap();assert(manager.stage(volatileCard)==nullptr);assert(!manager.claimAccess(event.id,event.uid));
        assert(manager.handle(ramReader,bytes(volatileCard),0x20,true));
        assert(manager.handle(ramReader,bytes(volatileCard),0x20,true));event=events.back();assert(event.authenticated());assert(!manager.claimAccess(event.id,event.uid));
        event=tap();assert(manager.startProvision("Owned new card")==nullptr);assert(!manager.claimAccess(event.id,event.uid));manager.cancel();
        event=tap();assert(manager.revoke(card.uid)==nullptr);assert(!manager.claimAccess(event.id,event.uid));
        event=tap();assert(event.reason==AccessReason::Revoked);claimed=manager.claimAccess(event.id,event.uid);assert(claimed&&!claimed->authenticated());
        std::cout<<"One-time HTTPS access claim: valid, forged, replay, expiry, supersession, unknown, denied, publish failure, lock, revocation and RAM-only rejection passed\n";
        return 0;
    }
    if (argc>1 && std::string(argv[1])=="provision") {
        manager.begin();
        VaultKey vault{};for(size_t i=0;i<vault.size();++i)vault[i]=uint8_t(i+1);
        assert(manager.startProvision("Owned card")!=nullptr);
        assert(manager.createVault(vault,false)==nullptr);
        unsigned events=0;manager.setEventSink([&](const AccessEvent&){++events;return true;});
        assert(manager.autoUnlockVault(vault)==nullptr);
        ProvisionKeys keys;for(size_t i=0;i<16;++i){keys.picc[i]=uint8_t(i+1);keys.admin[i]=uint8_t(i+41);keys.access[i]=uint8_t(i+81);}
        const CardUid uid{4,1,2,3,4,5,6};auto other=uid;other[6]=7;
        Card card(keys);auto scan=[&](Card& c,const CardUid& u){return manager.handle(c,Bytes(u.begin(),u.end()),0x20,true,true);};
        assert(manager.startProvision("Owned card")==nullptr);
        assert(manager.snapshot().provisionPhase==1 && manager.snapshot().pendingSeconds==60);
        assert(manager.autoUnlockVault(vault)!=nullptr && manager.stage(makeCard(9))!=nullptr);
        assert(scan(card,uid)&&card.writes==0 && manager.snapshot().provisionPhase==2);
        const auto inspected=manager.snapshot();
        assert(inspected.provisionUid==uid && inspected.provisionLabel=="Owned card" && inspected.pendingSeconds==180);
        const unsigned readCalls=card.calls;assert(scan(card,uid)&&card.calls==readCalls); // no confirm, no write
        assert(manager.confirmProvision(other,inspected.provisionId,keys)!=nullptr);
        auto mismatch=inspected.provisionId;mismatch[0]^=1;
        assert(manager.confirmProvision(uid,mismatch,keys)!=nullptr);
        assert(manager.confirmProvision(uid,inspected.provisionId,keys)==nullptr);
        assert(manager.snapshot().provisionPhase==3);
        Card wrong(keys);assert(scan(wrong,other)&&wrong.calls==0&&!manager.snapshot().pendingSeconds);
        assert(manager.startProvision("Owned card")==nullptr && scan(card,uid));
        assert(manager.confirmProvision(uid,manager.snapshot().provisionId,keys)==nullptr);
        manager.cancel();assert(!manager.snapshot().provisionPhase&&card.writes==0);
        assert(manager.startProvision("Owned card")==nullptr&&scan(card,uid));
        testClockUs+=181LL*1000000;manager.expire();assert(!manager.snapshot().provisionPhase&&card.writes==0);
        assert(manager.startProvision("Owned card")==nullptr&&scan(card,uid));
        assert(manager.confirmProvision(uid,manager.snapshot().provisionId,keys)==nullptr);
        assert(scan(card,uid)&&card.writes==5 && events==0 && manager.snapshot().cards.size()==1);
        Registry durable;assert(openVault(manager.backupVault(),vault,durable)&&durable.find(uid)&&durable.find(uid)->key==keys.access);
        assert(scan(card,uid)&&events==1);
        assert(manager.startProvision("Already registered")==nullptr&&scan(card,uid)&&card.writes==5&&!manager.snapshot().pendingSeconds);
        Card interrupted(keys);assert(manager.startProvision("Another card")==nullptr&&scan(interrupted,other));
        assert(manager.confirmProvision(other,manager.snapshot().provisionId,keys)!=nullptr); // no duplicate access key
        manager.lockVault(); assert(!manager.snapshot().provisionPhase);
        std::cout<<"Native enrollment state machine, wrong UID/session, cancel, expiry, no access until registered and encrypted commit passed\n";
        return 0;
    }
    if (argc>1) {
        VaultKey key{};for(size_t i=0;i<key.size();++i)key[i]=uint8_t(i+1);
        VaultNonce nonce{};nonce[0]=1;
        Registry preexisting;
        const auto card=makeCard(7,true);
        assert(preexisting.addVerified(card,[](const Registry&){return true;})==RegistryResult::Ok);
        std::vector<uint8_t> envelope;
        assert(sealVault(preexisting,key,nonce,envelope));
        const std::string mode=argv[1];
        if(mode=="legacy")testNvsValues["cards_v1"]=preexisting.encode();
        else testNvsValues["cards_v2"]=envelope;
        if(mode=="review")testNvsValues["review_v2"]={1};
        manager.begin();
        manager.setEventSink([](const AccessEvent&){return true;});
        Reader reader(card);
        assert(!manager.snapshot().storageReady && !manager.snapshot().mqttEnabled);
        assert(manager.handle(reader,bytes(card),0x20,true) && reader.calls==0);
        if(mode=="legacy"){
            assert(manager.snapshot().legacyPresent && manager.createVault(key,false)!=nullptr);
            assert(manager.createVault(key,true)==nullptr && manager.snapshot().vaultUnlocked);
            assert(!testNvsValues.count("cards_v1") && testNvsValues.count("cards_v2"));
        }else if(mode=="review"){
            assert(manager.snapshot().reviewRequired && manager.autoUnlockVault(key)!=nullptr);
            assert(manager.unlockVault(key)==nullptr && manager.setMqttEnabled(true)!=nullptr);
            assert(manager.confirmRestoredVault()==nullptr);
            assert(manager.autoUnlockVault(key)==nullptr);
        }else{
            assert(manager.autoUnlockVault(key)==nullptr && manager.snapshot().mqttEnabled);
            assert(manager.handle(reader,bytes(card),0x20,true) && reader.calls==3);
        }
        std::cout<<"DESFire startup scenario "<<mode<<" passed\n";
        return 0;
    }
    manager.begin();
    assert(manager.snapshot().rngReady && manager.snapshot().storageReady);
    assert(!testEntropyEnabled);
    assert(!manager.snapshot().mqttEnabled);
    std::vector<AccessEvent> events;
    bool sinkReady = true;
    manager.setEventSink([&](const AccessEvent& event) { events.push_back(event); return sinkReady; });
    assert(accessTopic("ESP_test") == "ESP_test/desfire/auth");
    assert(accessTopic("").empty() && accessTopic("x/#").empty() && accessTopic("x+").empty());
    assert(secureTransport(true,false,true,true,false));
    assert(secureTransport(true,false,true,false,true));
    assert(!secureTransport(false,false,true,true,true));
    assert(!secureTransport(true,true,true,true,true));
    assert(!secureTransport(true,false,false,true,true));
    assert(!secureTransport(true,false,true,false,false));
    assert(!clockReady(0) && clockReady(1704067200LL));
    const auto c1=makeCard(1);
    Reader r1(c1);
    assert(manager.handle(r1,bytes(c1),0x20,true) && !r1.calls);
    assert(manager.stage(c1)==nullptr && manager.snapshot().pendingSeconds==60);
    assert(manager.stage(c1)!=nullptr);
    testClockUs=61LL*1000000;
    manager.expire();
    assert(manager.snapshot().pendingSeconds==0 && manager.handle(r1,bytes(c1),0x20,true));
    assert(manager.stage(c1)==nullptr);
    assert(manager.handle(r1,Bytes({4,1,2,3}),0x20,true) && !r1.calls);
    assert(manager.snapshot().cards.empty() && !manager.snapshot().pendingSeconds);
    assert(manager.stage(c1)==nullptr);
    assert(manager.handle(r1,bytes(c1),0x20,false) && !r1.calls);
    assert(manager.snapshot().cards.empty());
    assert(manager.stage(c1)==nullptr);
    r1.reject=true;
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==2);
    assert(manager.snapshot().cards.empty());
    r1.calls=0; r1.reject=false;
    assert(manager.stage(c1)==nullptr);
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==3);
    assert(manager.snapshot().cards.size()==1 && !testNvsWrites);
    assert(events.empty());
    r1.calls=0;
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==3 && events.empty());
    assert(manager.setMqttEnabled(true)==nullptr && manager.snapshot().mqttEnabled);
    r1.calls=0;
    assert(manager.handle(r1,bytes(c1),0,false) && r1.calls==0);
    assert(events.size()==1 && !events.back().authenticated() && events.back().reason==AccessReason::InvalidTag);
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==3);
    assert(events.size()==2 && events.back().authenticated() && events.back().uid==c1.uid);
    r1.reject=true; r1.calls=0;
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==2);
    assert(events.size()==3 && !events.back().authenticated());
    r1.reject=false; r1.calls=0; sinkReady=false;
    assert(manager.handle(r1,bytes(c1),0x20,true) && r1.calls==3);
    assert(events.size()==4 && manager.snapshot().status=="Card authenticated; MQTT event not sent");
    sinkReady=true;
    assert(manager.stage(makeCard(9))==nullptr);
    r1.calls=0; assert(manager.handle(r1,bytes(c1),0x20,true) && !r1.calls && events.size()==4);
    manager.cancel();
    assert(manager.revoke(c1.uid)==nullptr);
    r1.calls=0;
    assert(manager.handle(r1,bytes(c1),0x20,true) && !r1.calls);
    assert(events.size()==5 && events.back().reason==AccessReason::Revoked && !events.back().authenticated());
    const auto c2=makeCard(2,true);
    assert(manager.stage(c2)!=nullptr); // no plaintext persistence
    VaultKey vaultKey{};
    for(size_t i=0;i<vaultKey.size();++i)vaultKey[i]=uint8_t(i+1);
    auto wrongKey=vaultKey;wrongKey[0]^=1;
    assert(manager.createVault(vaultKey,false)==nullptr);
    assert(manager.snapshot().vaultUnlocked && testNvsWrites==1);
    assert(!manager.snapshot().mqttEnabled);
    assert(manager.autoUnlockVault(wrongKey)!=nullptr);
    assert(manager.autoUnlockVault(vaultKey)==nullptr);
    Reader r2(c2);
    assert(manager.stage(c2)==nullptr);
    assert(manager.handle(r2,bytes(c2),0x20,true) && r2.calls==3);
    assert(testNvsWrites==2 && events.size()==5); // enrollment is not access
    assert(manager.setMqttEnabled(false)==nullptr && !manager.snapshot().mqttEnabled);
    r2.calls=0; assert(manager.handle(r2,bytes(c2),0x20,true) && r2.calls==3 && events.size()==5);
    Registry persisted;
    auto backup=manager.backupVault();
    assert(backup==testNvsValues.at("cards_v2") && !testNvsValues.count("cards_v1"));
    assert(!openVault(backup,wrongKey,persisted));
    assert(openVault(backup,vaultKey,persisted) && persisted.entries().size()==1);
    auto tampered=backup; tampered.back()^=1;
    assert(!openVault(tampered,vaultKey,persisted));
    manager.lockVault();
    assert(!manager.snapshot().vaultUnlocked && !manager.snapshot().mqttEnabled && manager.snapshot().autoPaused);
    assert(manager.autoUnlockVault(vaultKey)!=nullptr);
    assert(manager.handle(r2,bytes(c2),0x20,true) && manager.handle(r2,bytes(c2),0,false));
    assert(!manager.handle(r2,Bytes({4,1,2,3}),0,false));
    assert(manager.unlockVault(wrongKey)!=nullptr);
    assert(manager.unlockVault(vaultKey)==nullptr && manager.snapshot().cards.size()==1);
    assert(persisted.find(c2.uid) && !persisted.find(c2.uid)->revoked);
    assert(manager.revoke(c2.uid)==nullptr);
    auto revokedBackup=manager.backupVault();
    assert(revokedBackup!=backup && openVault(revokedBackup,vaultKey,persisted) && persisted.find(c2.uid)->revoked &&
           persisted.find(c2.uid)->key==AesKey{});
    manager.lockVault();
    assert(manager.restoreVault(wrongKey,revokedBackup)!=nullptr);
    assert(manager.restoreVault(vaultKey,tampered)!=nullptr);
    assert(manager.backupVault()==revokedBackup);
    assert(manager.restoreVault(vaultKey,revokedBackup)==nullptr);
    assert(!manager.snapshot().vaultUnlocked && manager.snapshot().reviewRequired && manager.backupVault()!=revokedBackup);
    assert(manager.unlockVault(vaultKey)==nullptr && manager.snapshot().cards[0].revoked);
    assert(manager.setMqttEnabled(true)!=nullptr);
    assert(manager.confirmRestoredVault()==nullptr && !manager.snapshot().reviewRequired);
    const auto c3=makeCard(3,true);
    Reader r3(c3);
    assert(manager.stage(c3)==nullptr);
    manager.cancel();
    assert(!manager.snapshot().pendingSeconds && manager.handle(r3,bytes(c3),0x20,true));
    assert(manager.stage(c3)==nullptr);
    testNvsFail=true;
    assert(manager.handle(r3,bytes(c3),0x20,true));
    assert(!manager.snapshot().storageReady && manager.snapshot().cards.size()==1);
    assert(manager.stage(c3)!=nullptr);
    assert(manager.setMqttEnabled(true)!=nullptr);
    std::cout << "DESFire registry, enrollment, encrypted vault, backup and authenticated event flow checks passed\n";
}
