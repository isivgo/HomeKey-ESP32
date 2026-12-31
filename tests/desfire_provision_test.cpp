#include "desfire_provision_fixture.hpp"
int main(){
    // FIPS DES known-answer vector plus cross-check with OpenSSL.
    const uint8_t key[]={0x13,0x34,0x57,0x79,0x9b,0xbc,0xdf,0xf1},plain[]={1,0x23,0x45,0x67,0x89,0xab,0xcd,0xef},cipher[]={0x85,0xe8,0x13,0x54,0x0f,0x0a,0xb4,0x05};
    uint8_t b[8]{};factoryDesBlock(key,true,plain,b);assert(std::equal(b,b+8,cipher));factoryDesBlock(key,false,cipher,b);assert(std::equal(b,b+8,plain));
    for(unsigned i=0;i<100;++i){Block k{},in{},out{};for(size_t j=0;j<8;++j){k[j]=uint8_t(i*13+j*23);in[j]=uint8_t(i*51+j*17);}cryptBlock(false,k,true,in.data(),out.data());factoryDesBlock(k.data(),true,in.data(),b);assert(std::equal(b,b+8,out.begin()));factoryDesBlock(k.data(),false,b,b);assert(std::equal(b,b+8,in.begin()));}
    ProvisionKeys keys;for(size_t i=0;i<16;++i){keys.picc[i]=uint8_t(i+1);keys.admin[i]=uint8_t(i+41);keys.access[i]=uint8_t(i+81);}assert(keys.valid());Crypto crypto;
    Card card(keys);assert(inspectBlankCard(card,crypto)==ProvisionResult::Ready&&card.writes==0);
    card.calls=0;assert(personalizeBlankCard(card,crypto,crypto,keys)==ProvisionResult::Ready&&card.writes==5);
    const unsigned steps=card.calls;assert(card.aesPicc&&card.hasApp&&card.picc==keys.picc&&card.admin==keys.admin&&card.access==keys.access);
    for(unsigned fail=1;fail<=steps;++fail){Card lost(keys);lost.failAt=fail;assert(personalizeBlankCard(lost,crypto,crypto,keys)!=ProvisionResult::Ready);assert(lost.calls==fail);}
    Card used(keys);used.hasApp=true;assert(personalizeBlankCard(used,crypto,crypto,keys)==ProvisionResult::NotBlank&&used.writes==0);
    Card wrong(keys);wrong.wrongChallenge=true;assert(personalizeBlankCard(wrong,crypto,crypto,keys)==ProvisionResult::FactoryAuthFailed&&wrong.writes==0);
    Card settings(keys);settings.badFactorySettings=true;assert(personalizeBlankCard(settings,crypto,crypto,keys)==ProvisionResult::NotBlank&&settings.writes==0);
    Card mac(keys);mac.badMac=true;assert(personalizeBlankCard(mac,crypto,crypto,keys)!=ProvisionResult::Ready&&mac.writes==2);
    Card rng(keys);crypto.failRandom=true;assert(personalizeBlankCard(rng,crypto,crypto,keys)==ProvisionResult::CryptoFailed&&rng.writes==0);crypto.failRandom=false;
    Card dup(keys);keys.access=keys.picc;assert(personalizeBlankCard(dup,crypto,crypto,keys)==ProvisionResult::CryptoFailed&&dup.calls==0);
    std::cout<<"Native DESFire personalization: DES cross-check, authenticated transcript, "<<steps<<" interrupted exchanges, used-card and CMAC rejection passed\n";
}
