#pragma once
// Host-only card emulator, independent OpenSSL block primitives. This tests
// the reader transcript, not actual DESFire silicon or PN532 hardware.
#include "DesfireProvision.hpp"
#include "DesfireFactoryDes.hpp"
#include "NfcReader.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <cassert>
#include <cstring>
#include <iostream>
#include <memory>
using namespace desfire;
using Bytes=std::vector<uint8_t>;
namespace {
using Block=AesKey;
const Block provisionRndA{0xb9,0x8f,0x4c,0x50,0xcf,0x1c,0x2e,0x08,0x4f,0xd1,0x50,0xe3,0x39,0x92,0xb0,0x48};
const Block provisionRndB{0x91,0x51,0x79,0x75,0x19,0x0d,0xce,0xa6,0x10,0x49,0x48,0xef,0xa3,0x08,0x5c,0x1b};
void cryptBlock(bool aes,const Block& key,bool encrypt,const uint8_t* in,uint8_t* out){
    std::array<uint8_t,24> k{};for(size_t i=0;i<24;++i)k[i]=key[i%8];
    auto ctx=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    int n=0,f=0;
    assert(ctx && EVP_CipherInit_ex(ctx.get(),aes?EVP_aes_128_ecb():EVP_des_ede3_ecb(),nullptr,aes?key.data():k.data(),nullptr,encrypt)==1);
    assert(EVP_CIPHER_CTX_set_padding(ctx.get(),0)==1);
    assert(EVP_CipherUpdate(ctx.get(),out,&n,in,aes?16:8)==1 && n==(aes?16:8));
    uint8_t final[16]{};assert(EVP_CipherFinal_ex(ctx.get(),final,&f)==1 && f==0);
}
void xorb(uint8_t* p,const uint8_t* q,size_t n){for(size_t i=0;i<n;++i)p[i]^=q[i];}
// Standard CBC direction, including the legacy card's inverse receive op.
Bytes chained(bool aes,const Block& key,Block& iv,Bytes b,bool send,bool encrypt){
    const size_t n=aes?16:8;assert(b.size()%n==0);
    if(!aes)iv={};
    for(size_t i=0;i<b.size();i+=n){Block tmp{},input{};std::copy_n(b.begin()+i,n,input.begin());
        if(send)xorb(input.data(),iv.data(),n);
        cryptBlock(aes,key,encrypt,input.data(),tmp.data());
        if(send)iv=tmp;else{xorb(tmp.data(),iv.data(),n);std::copy_n(input.begin(),n,iv.begin());}
        std::copy_n(tmp.begin(),n,b.begin()+i);}
    return b;
}
Block cmac(const Block& key,Block iv,Bytes b){
    Block sub{},z{};cryptBlock(true,key,true,z.data(),sub.data());
    auto d=[&](){uint8_t carry=0;for(int i=15;i>=0;--i){uint8_t next=sub[i]>>7;sub[i]=uint8_t((sub[i]<<1)|carry);carry=next;}if(carry)sub[15]^=0x87;};
    d();if(b.empty()||b.size()%16){d();b.push_back(128);while(b.size()%16)b.push_back(0);}xorb(b.data()+b.size()-16,sub.data(),16);
    chained(true,key,iv,b,true,true);return iv;
}
uint32_t crc(const Bytes& b,bool aes){
    uint32_t v=aes?0xffffffff:0x6363; // independently feed one wire bit at a time
    for(uint8_t x:b) for(unsigned bit=0;bit<8;++bit){bool flip=(v&1)^((x>>bit)&1);v>>=1;if(flip)v^=aes?0xedb88320u:0x8408u;}
    return v;
}
void checkCrc(const Bytes& actual,size_t offset,const Bytes& source,bool aes){const uint32_t v=crc(source,aes);for(unsigned i=0;i<(aes?4u:2u);++i)assert(actual.at(offset+i)==uint8_t(v>>(i*8)));}
struct Crypto:ProvisionCrypto,AuthCrypto{
    bool failRandom=false;
    bool random(uint8_t* out,size_t n)override{if(failRandom)return false;std::copy_n(provisionRndA.begin(),n,out);return true;}
    bool block(bool aes,const AesKey& key,bool encrypt,const uint8_t* in,uint8_t* out)override{
        if(!aes)factoryDesBlock(key.data(),encrypt,in,out);else cryptBlock(true,key,encrypt,in,out);return true;}
    bool cbc(const AesKey& key,bool encrypt,const uint8_t* in,size_t n,uint8_t* out)override{Block iv{};auto b=chained(true,key,iv,Bytes(in,in+n),encrypt,encrypt);std::copy(b.begin(),b.end(),out);return true;}
};
struct Card:INfcReader{
    ProvisionKeys expected;
    bool aesPicc=false,hasApp=false,appSelected=false,authenticated=false,authAes=false,ev2=false,wrongChallenge=false,badMac=false;
    bool badFactorySettings=false;uint8_t settings=0x0f,appSettings=0x09,authNo=0;
    Block picc{},admin{},access{},session{},iv{};
    unsigned writes=0,calls=0,failAt=0;
    explicit Card(const ProvisionKeys& keys):expected(keys){}
    void status(Bytes& resp,uint8_t sw=0){resp.push_back(0x91);resp.push_back(sw);}
    void response(Bytes& resp,Bytes data,bool protect){resp=data;if(protect){data.push_back(0);iv=cmac(session,iv,data);resp.insert(resp.end(),iv.begin(),iv.begin()+8);if(badMac)resp.back()^=1;}status(resp);}
    bool exchangeApdu(const Bytes& apdu,Bytes& out,uint32_t)override{
        ++calls;if(failAt==calls)return false;
        assert(apdu.size()>=5 && apdu[0]==0x90 && apdu[2]==0 && apdu[3]==0 && apdu.back()==0);
        Bytes params;if(apdu.size()>5){assert(apdu.size()==size_t(apdu[4])+6);params.assign(apdu.begin()+5,apdu.end()-1);}
        const uint8_t op=apdu[1];out.clear();
        if(op==0x5a){assert(params.size()==3);appSelected=params!=Bytes{0,0,0};assert(!appSelected||(hasApp&&params==Bytes(kProvisionAid.begin(),kProvisionAid.end())));authenticated=false;status(out);return true;}
        if(op==0x0a||op==0xaa||op==0x71){authNo=params.at(0);authAes=op!=0x0a;ev2=op==0x71;assert(authNo<=1);assert(!appSelected?authNo==0:true);assert(authAes==(appSelected||aesPicc));authenticated=false;iv={};
            const Block& k=appSelected?(authNo?access:admin):picc;
            const size_t n=authAes?16:8;out=chained(authAes,k,iv,Bytes(provisionRndB.begin(),provisionRndB.begin()+n),true,true);status(out,0xaf);return true;}
        if(op==0xaf){const Block& k=appSelected?(authNo?access:admin):picc;const size_t n=authAes?16:8;assert(params.size()==2*n);if(ev2)iv={};
            Bytes decoded=chained(authAes,k,iv,params,false,!authAes);
            assert(std::equal(decoded.begin(),decoded.begin()+n,provisionRndA.begin()));
            for(size_t i=0;i<n;++i)assert(decoded[n+i]==provisionRndB[(i+1)%n]);
            Bytes result(ev2?32:n,0);for(size_t i=0;i<n;++i)result[(ev2?4:0)+i]=provisionRndA[(i+1)%n];
            if(wrongChallenge)result[0]^=1;
            if(ev2)iv={};
            out=chained(authAes,k,iv,result,true,true);status(out);
            session={};std::copy_n(provisionRndA.begin(),4,session.begin());std::copy_n(provisionRndB.begin(),4,session.begin()+4);if(authAes){std::copy_n(provisionRndA.begin()+12,4,session.begin()+8);std::copy_n(provisionRndB.begin()+12,4,session.begin()+12);}iv={};authenticated=true;return true;}
        assert(authenticated&&!ev2);
        if(op==0x6a||op==0x45||op==0xca){Bytes cmd{op};cmd.insert(cmd.end(),params.begin(),params.end());if(authAes)iv=cmac(session,iv,cmd);
            if(op==0x6a){assert(!appSelected&&params.empty());response(out,hasApp?Bytes(kProvisionAid.begin(),kProvisionAid.end()):Bytes{},authAes);}
            if(op==0x45){assert(params.empty());response(out,{appSelected?appSettings:uint8_t(badFactorySettings?0x0e:settings),uint8_t(appSelected?0x82:aesPicc?0x81:1)},authAes);}
            if(op==0xca){assert(!appSelected&&aesPicc&&settings==9&&!hasApp);assert(params==Bytes({1,0x4b,0x48,9,0x82}));hasApp=true;++writes;response(out,{},true);}return true;}
        if(op==0x54){assert(!appSelected&&aesPicc);Bytes plain=chained(true,session,iv,params,false,false);assert(plain[0]==9);checkCrc(plain,1,{0x54,9},true);assert(std::all_of(plain.begin()+5,plain.end(),[](auto b){return b==0;}));settings=9;++writes;response(out,{},true);return true;}
        if(op==0xc4){auto no=params.at(0);assert(no==0x80||no<=1);assert((no==0x80)==!appSelected);const bool same=(no&0xf)==authNo;
            Bytes plain=chained(authAes,session,iv,Bytes(params.begin()+1,params.end()),false,!authAes);const auto& k=no==0x80?expected.picc:no==0?expected.admin:expected.access;
            assert(std::equal(k.begin(),k.end(),plain.begin())&&plain.at(16)==0);
            Bytes input;if(authAes)input={0xc4,no};input.insert(input.end(),plain.begin(),plain.begin()+17);checkCrc(plain,17,input,authAes);size_t last=17+(authAes?4:2);
            if(!same){checkCrc(plain,last,Bytes(k.begin(),k.end()),authAes);last+=authAes?4:2;}
            assert(std::all_of(plain.begin()+last,plain.end(),[](auto b){return b==0;}));
            if(no==0x80){picc=k;aesPicc=true;}else if(no==0)admin=k;else access=k;
            ++writes;response(out,{},authAes&&!same);if(same)authenticated=false;return true;}
        assert(false);return false;
    }
    bool init()override{return true;}void stop()override{}bool isConnected()const override{return true;}
    uint8_t getFwMajor()const override{return 0;}uint8_t getFwMinor()const override{return 0;}bool beginDiscovery()override{return true;}
    bool pollForTag(Bytes&,std::array<uint8_t,2>&,uint8_t&,uint32_t)override{return false;}bool isTagStillPresent()override{return true;}void releaseTag()override{}void endDiscovery()override{}bool healthCheck()override{return true;}bool updateECP()override{return true;}
};
} // namespace
