#include "DesfireProvision.hpp"
#include "NfcReader.hpp"
#include <algorithm>
#include <initializer_list>

namespace desfire {
namespace {
using Bytes = std::vector<uint8_t>;
struct SecretBytes : Bytes {
    using Bytes::Bytes;
    ~SecretBytes() { wipe(data(), size()); }
};
struct SecretBlock : AesKey {
    SecretBlock() : AesKey{} {}
    ~SecretBlock() { wipe(data(), size()); }
};
// ISO14443-A CRC (little endian) and DESFire EV1 CRC32 (no final XOR).
void appendCrc(SecretBytes& b, size_t from, bool aes) {
    uint32_t crc = aes ? 0xffffffffu : 0x6363u;
    const uint32_t poly = aes ? 0xedb88320u : 0x8408u;
    for (size_t i=from;i<b.size();++i) {
        crc ^= b[i];
        for (int j=0;j<8;++j) crc = (crc >> 1) ^ ((crc & 1) ? poly : 0);
    }
    for (unsigned i=0;i<(aes?4u:2u);++i) b.push_back(uint8_t(crc >> (8*i)));
}
bool equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff=0; for(size_t i=0;i<n;++i) diff |= a[i]^b[i]; return !diff;
}
void dbl(AesKey& x) {
    const bool carry = x[0]&0x80;
    for(size_t i=0;i<x.size()-1;++i) x[i]=uint8_t((x[i]<<1)|(x[i+1]>>7));
    x.back()=uint8_t((x.back()<<1)^(carry?0x87:0));
}
class Session {
public:
    Session(INfcReader& r, ProvisionCrypto& c) : reader(r), crypto(c) {}
    bool cryptoError=false;
    bool select(const ApplicationId& aid) {
        session.fill(0); iv.fill(0); authenticated=false;
        SecretBytes cmd{0x5a,aid[0],aid[1],aid[2]}, out;
        return exchange(cmd,out,0) && out.empty();
    }
    bool auth(bool aes, uint8_t no, const AesKey& key) {
        authenticated=false; aesMode=aes; iv.fill(0); session.fill(0);
        const size_t n=aes?16:8;
        SecretBytes cmd{uint8_t(aes?0xaa:0x0a),no}, b;
        SecretBlock a;
        if(!exchange(cmd,b,0xaf)||b.size()!=n) return false;
        if(!chain(key,b.data(),n,false,false)) return false;
        if(!crypto.random(a.data(),n)) {cryptoError=true;return false;}
        SecretBytes token(2*n);
        std::copy_n(a.begin(),n,token.begin());
        for(size_t i=0;i<n;++i) token[n+i]=b[(i+1)%n];
        if(!chain(key,token.data(),token.size(),true,aes))return false;
        SecretBytes step; step.reserve(33);step.push_back(0xaf);step.insert(step.end(),token.begin(),token.end());
        SecretBytes reply;
        if(!exchange(step,reply,0)||reply.size()!=n||!chain(key,reply.data(),n,false,false))return false;
        uint8_t diff=0;for(size_t i=0;i<n;++i)diff|=reply[i]^a[(i+1)%n];
        if(diff)return false;
        std::copy_n(a.begin(),4,session.begin());std::copy_n(b.begin(),4,session.begin()+4);
        if(aes){std::copy_n(a.begin()+12,4,session.begin()+8);std::copy_n(b.begin()+12,4,session.begin()+12);}
        iv.fill(0);authenticated=true;authKey=no;return true;
    }
    bool plain(SecretBytes& cmd, SecretBytes& out, size_t expected) {
        if(!authenticated)return false;
        if(aesMode && !cmac(cmd.data(),cmd.size()))return false;
        if(!exchange(cmd,out,0))return false;
        return validateReply(out,expected,false);
    }
    bool encrypted(SecretBytes& cmd, size_t offset, bool sameKey) {
        if(!authenticated || offset>=cmd.size())return false;
        const size_t blockSize=aesMode?16:8;
        cmd.resize(offset+((cmd.size()-offset+blockSize-1)/blockSize)*blockSize,0);
        if(!chain(session,cmd.data()+offset,cmd.size()-offset,true,aesMode))return false;
        SecretBytes out;
        if(!exchange(cmd,out,0)||!validateReply(out,0,sameKey))return false;
        if(sameKey){authenticated=false;session.fill(0);iv.fill(0);}
        return true;
    }
    bool changeKey(uint8_t no,const AesKey& next) {
        // Profile only changes the authenticated key or a NEW factory-zero
        // application key. Never accept arbitrary old key / unknown card state.
        SecretBytes cmd;cmd.reserve(50);cmd.push_back(0xc4);cmd.push_back(no);
        cmd.insert(cmd.end(),next.begin(),next.end());cmd.push_back(0);
        const bool same=(no&0xf)==authKey;
        appendCrc(cmd,aesMode?0:2,aesMode);
        if(!same){SecretBytes raw;raw.reserve(20);raw.insert(raw.end(),next.begin(),next.end());appendCrc(raw,0,aesMode);cmd.insert(cmd.end(),raw.end()- (aesMode?4:2),raw.end());}
        return encrypted(cmd,2,same);
    }
    bool changeSettings(uint8_t settings) {
        SecretBytes cmd;cmd.reserve(20);cmd.push_back(0x54);cmd.push_back(settings);appendCrc(cmd,0,true);
        return encrypted(cmd,1,false);
    }
private:
    INfcReader& reader; ProvisionCrypto& crypto;
    SecretBlock session,iv;
    bool aesMode=false,authenticated=false;uint8_t authKey=0;
    bool exchange(const SecretBytes& cmd,SecretBytes& out,uint8_t status) {
        if(cmd.empty()||cmd.size()>55)return false;
        SecretBytes wrapped{0x90,cmd[0],0,0};wrapped.reserve(61);
        if(cmd.size()>1){wrapped.push_back(uint8_t(cmd.size()-1));wrapped.insert(wrapped.end(),cmd.begin()+1,cmd.end());}
        wrapped.push_back(0);
        out.clear();
        if(!reader.exchangeApdu(wrapped,out,500)||out.size()<2||out[out.size()-2]!=0x91||out.back()!=status)return false;
        out.resize(out.size()-2);return true;
    }
    bool block(const AesKey& key,bool encrypt,const uint8_t* in,uint8_t* out) {
        if(crypto.block(aesMode,key,encrypt,in,out))return true;
        cryptoError=true;return false;
    }
    // Legacy DES uses the decrypt primitive for PCD sends and resets IV at
    // each frame; EV1 AES uses normal CBC and carries IV across frames.
    bool chain(const AesKey& key,uint8_t* data,size_t n,bool sending,bool encrypt) {
        const size_t bs=aesMode?16:8;
        if(!aesMode)iv.fill(0);
        SecretBlock input,output;
        for(size_t i=0;i<n;i+=bs){
            std::copy_n(data+i,bs,input.begin());
            if(sending)for(size_t j=0;j<bs;++j)input[j]^=iv[j];
            if(!block(key,encrypt,input.data(),output.data()))return false;
            if(sending)std::copy_n(output.begin(),bs,iv.begin());
            else {for(size_t j=0;j<bs;++j)output[j]^=iv[j];std::copy_n(input.begin(),bs,iv.begin());}
            std::copy_n(output.begin(),bs,data+i);
        }
        return true;
    }
    bool cmac(const uint8_t* data,size_t n) {
        SecretBlock sub,zero;
        if(!block(session,true,zero.data(),sub.data()))return false;
        dbl(sub);const bool complete=n && n%16==0;if(!complete)dbl(sub);
        SecretBytes buf;buf.reserve(((n+16)/16)*16);buf.insert(buf.end(),data,data+n);
        if(!complete){buf.push_back(0x80);buf.resize(((buf.size()+15)/16)*16,0);}
        for(size_t i=0;i<16;++i)buf[buf.size()-16+i]^=sub[i];
        return chain(session,buf.data(),buf.size(),true,true);
    }
    bool validateReply(SecretBytes& out,size_t expected,bool changedKey) {
        if(!aesMode)return out.size()==expected;
        // Same-key ChangeKey invalidates the session; a status-only reply is
        // acceptable ONLY there. All other AES replies require verified CMAC.
        if(changedKey && !expected && out.empty())return true;
        if(out.size()!=expected+8)return false;
        SecretBytes macInput(out.begin(),out.begin()+expected);macInput.push_back(0);
        if(!cmac(macInput.data(),macInput.size())||!equal(iv.data(),out.data()+expected,8))return false;
        out.resize(expected);return true;
    }
};
ProvisionResult inspect(Session& s) {
    const AesKey zero{};
    if(!s.select({0,0,0})||!s.auth(false,0,zero))return ProvisionResult::FactoryAuthFailed;
    SecretBytes list{0x6a},out;
    if(!s.plain(list,out,0))return ProvisionResult::NotBlank;
    SecretBytes settings{0x45};
    if(!s.plain(settings,out,2)||out[0]!=0x0f||out[1]!=0x01)return ProvisionResult::NotBlank;
    return ProvisionResult::Ready;
}
} // namespace
bool ProvisionKeys::valid() const {return validKey(picc)&&validKey(admin)&&validKey(access)&&picc!=admin&&picc!=access&&admin!=access;}
const char* provisionResult(ProvisionResult r) {
    switch(r){
    case ProvisionResult::Ready:return "Ready";
    case ProvisionResult::NotBlank:return "Not a supported blank factory card; no writes";
    case ProvisionResult::FactoryAuthFailed:return "Factory authentication failed; no writes";
    case ProvisionResult::PiccChange:return "PICC key change uncertain; use saved recovery file";
    case ProvisionResult::PiccVerify:return "PICC key verification failed; use saved recovery file";
    case ProvisionResult::PiccSettings:return "PICC settings change uncertain; use saved recovery file";
    case ProvisionResult::AppCreate:return "Application creation uncertain; use saved recovery file";
    case ProvisionResult::AppVerify:return "Application verification failed; use saved recovery file";
    case ProvisionResult::AccessChange:return "Access key change uncertain; use saved recovery file";
    case ProvisionResult::AdminChange:return "Admin key change uncertain; use saved recovery file";
    case ProvisionResult::FinalVerify:return "Final verification failed; card not registered; use recovery file";
    default:return "Crypto failure; no further writes; retain recovery file";
    }
}
ProvisionResult inspectBlankCard(INfcReader& r,ProvisionCrypto& c) {
    Session s(r,c);const auto result=inspect(s);return s.cryptoError?ProvisionResult::CryptoFailed:result;
}
ProvisionResult personalizeBlankCard(INfcReader& r,ProvisionCrypto& c,AuthCrypto& ev2,const ProvisionKeys& keys) {
    if(!keys.valid())return ProvisionResult::CryptoFailed;
    Session s(r,c);
    auto result=inspect(s);if(result!=ProvisionResult::Ready)return s.cryptoError?ProvisionResult::CryptoFailed:result;
    const AesKey zero{};SecretBytes out;
    const auto perform=[&]() {
        if(!s.changeKey(0x80,keys.picc))return ProvisionResult::PiccChange;
        if(!s.select({0,0,0})||!s.auth(true,0,keys.picc))return ProvisionResult::PiccVerify;
        if(!s.changeSettings(0x09))return ProvisionResult::PiccSettings;
        SecretBytes settings{0x45};
        if(!s.plain(settings,out,2)||out[0]!=0x09)return ProvisionResult::PiccSettings;
        SecretBytes create{0xca,kProvisionAid[0],kProvisionAid[1],kProvisionAid[2],0x09,0x82};
        if(!s.plain(create,out,0))return ProvisionResult::AppCreate;
        SecretBytes list{0x6a};
        if(!s.plain(list,out,3)||!std::equal(out.begin(),out.end(),kProvisionAid.begin()))return ProvisionResult::AppVerify;
        if(!s.select(kProvisionAid)||!s.auth(true,0,zero))return ProvisionResult::AppVerify;
        if(!s.plain(settings,out,2)||out[0]!=0x09||(out[1]&0x0f)!=2)return ProvisionResult::AppVerify;
        if(!s.changeKey(1,keys.access))return ProvisionResult::AccessChange;
        if(!s.changeKey(0,keys.admin))return ProvisionResult::AdminChange;
        if(!s.select(kProvisionAid)||!s.auth(true,0,keys.admin))return ProvisionResult::FinalVerify;
        if(!s.plain(settings,out,2)||out[0]!=0x09||(out[1]&0x0f)!=2)return ProvisionResult::FinalVerify;
        return authenticateEv2First(r,ev2,kProvisionAid,1,keys.access)==AuthStatus::Authenticated ? ProvisionResult::Ready : ProvisionResult::FinalVerify;
    };
    result=perform();return s.cryptoError?ProvisionResult::CryptoFailed:result;
}
} // namespace desfire
