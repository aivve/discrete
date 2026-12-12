#include "delivery.h"
#include "crypto_pq/PqAead.h"
#include "crypto/crypto-util.h"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace CompactPQ { namespace {
template<size_t N>struct Secret {std::array<uint8_t,N> bytes{};~Secret(){sodium_memzero(bytes.data(),bytes.size());}};
struct Clean {void* p;size_t n;~Clean(){sodium_memzero(p,n);}};
void put(uint8_t* p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[i]=static_cast<uint8_t>(v>>(8*i));}
uint64_t get(const uint8_t* p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=uint64_t(p[i])<<(8*i);return v;}
CryptoPQ::Hash256 context(const Output& o,const CryptoPQ::Hash256& chain,const std::vector<CryptoPQ::InputRef>& inputs,uint32_t index){
  static constexpr char tag[]="discrete-compact-pq-delivery-v2";
  std::array<uint8_t,sizeof(tag)-1+32+32+1088+4+8> b{};size_t p=0;
  std::memcpy(b.data(),tag,sizeof(tag)-1);p+=sizeof(tag)-1;
  std::copy(chain.begin(),chain.end(),b.begin()+p);p+=32;auto ih=CryptoPQ::inputsHash(inputs);
  std::copy(ih.begin(),ih.end(),b.begin()+p);p+=32;std::copy(o.kemCt.begin(),o.kemCt.end(),b.begin()+p);p+=1088;
  put(b.data()+p,index,4);p+=4;put(b.data()+p,o.unlockHeight,8);return CryptoPQ::sha3_256(b.data(),b.size());
}
CryptoPQ::Hash256 derive(const CryptoPQ::KemShared& ss,const CryptoPQ::Hash256& ctx,bool mask){
  // Equal-sized labels, distinct derivations. No mask seed is transmitted.
  static constexpr char maskTag[]="discrete-compact-pq-mask-seed-v2";
  static constexpr char aeadTag[]="discrete-compact-pq-aead-keys-v2";
  static_assert(sizeof(maskTag)==sizeof(aeadTag));
  std::array<uint8_t,sizeof(maskTag)-1+32> b{};std::memcpy(b.data(),mask?maskTag:aeadTag,sizeof(maskTag)-1);
  std::copy(ctx.begin(),ctx.end(),b.end()-32);return CryptoPQ::hkdf_sha3_256(ss.data(),ss.size(),b.data(),b.size());
}
bool sample(const CryptoPQ::Hash256& seed,std::array<int16_t,768>& out){
  // Same B49 U5 bit sampler as the preserved suite-3 implementation.
  static constexpr char tag[]="XDS-COMPACT-PQ-COMMIT-MASK-v3\0R=X64+1\0Q=12289\0MASKS=12\0U5\0B=49\0";
  Secret<768*256*3/8> stream;Secret<sizeof(tag)-1+32+4> message;
  std::memcpy(message.bytes.data(),tag,sizeof(tag)-1);std::copy(seed.begin(),seed.end(),message.bytes.begin()+sizeof(tag)-1);
  std::array<int16_t,768> result{};Clean clear{result.data(),sizeof(result)};
  for(unsigned counter=0;counter<1024;counter++){
    put(message.bytes.data()+message.bytes.size()-4,counter,4);
    CryptoPQ::shake256(message.bytes.data(),message.bytes.size(),stream.bytes.data(),stream.bytes.size());
    size_t bit=0;unsigned norm=0;
    for(auto& c:result){bool accepted=false;
      for(unsigned attempt=0;attempt<256;attempt++){
        unsigned v=0;for(unsigned j=0;j<3;j++,bit++)v|=((stream.bytes[bit/8]>>(bit%8))&1U)<<j;
        if(v<5){c=static_cast<int16_t>(v)-2;accepted=true;break;}}
      if(!accepted)return false;norm+=unsigned(c*c);
    }
    if(norm<=2401){out=result;return true;}
  }
  return false;
}
std::array<uint8_t,400> aad(const Output& o,const CryptoPQ::Hash256& ctx){
  std::array<uint8_t,400> b;std::copy(ctx.begin(),ctx.end(),b.begin());
  std::copy(o.spendCommit.begin(),o.spendCommit.end(),b.begin()+32);std::copy(o.commitment.begin(),o.commitment.end(),b.begin()+64);return b;
}
bool recover(const Output& o,const CryptoPQ::KemShared& ss,const CryptoPQ::DsaPublicKey& pub,
 const CryptoPQ::Hash256& ctx,Opening& out,DepositScan* deposits = nullptr){
  if(o.kind!=AmountKind::Hidden || o.amount || o.payload.size()!=64)return false;
  auto key=derive(ss,ctx,false);Clean clearKey{key.data(),key.size()};auto ad=aad(o,ctx);
  auto plain=CryptoPQ::aead_decrypt(key,CryptoPQ::AeadNonce{},ad.data(),ad.size(),o.payload.data(),o.payload.size());
  if(!plain)return false;Clean clearPlain{plain->data(),plain->size()};if(plain->size()!=48)return false;
  Opening result;std::copy_n(plain->begin(),32,result.rho.begin());result.subaddress=get(plain->data()+32);result.amount=get(plain->data()+40);
  std::optional<size_t> matchedIndex;
  if (CryptoPQ::spendCommit(pub, result.rho) != o.spendCommit) {
    if (!deposits) return false;
    const auto& keys = deposits->keys;
    const auto match = std::find_if(keys.begin(), keys.end(), [&](const auto& key) {
      return CryptoPQ::spendCommit(key, result.rho) == o.spendCommit;
    });
    if (match == keys.end()) return false;
    matchedIndex = static_cast<size_t>(match - keys.begin());
  }
  auto seed=derive(ss,ctx,true);Clean clearSeed{seed.data(),seed.size()};if(!sample(seed,result.mask))return false;
  Commitment expected{};if(xds_cpq_commit(result.amount,result.mask.data(),result.mask.size(),expected.data(),expected.size())!=XDS_CPQ_OK || expected!=o.commitment)return false;
  out = result;
  if (deposits) deposits->matchedIndex = matchedIndex;
  return true;
}
} // namespace
Opening::~Opening(){sodium_memzero(&amount,sizeof(amount));sodium_memzero(&subaddress,sizeof(subaddress));sodium_memzero(rho.data(),rho.size());sodium_memzero(mask.data(),sizeof(mask));}
Output makeHiddenOutput(const CryptoPQ::KemPublicKey& view,const CryptoPQ::DsaPublicKey& spend,const CryptoPQ::Hash256& chain,
 const std::vector<CryptoPQ::InputRef>& inputs,uint32_t index,uint64_t unlock,uint64_t amount,uint64_t subaddress,Opening& sender){
  if(inputs.empty() || inputs.size()>2 || index>=32)throw std::invalid_argument("compact delivery context bounds");
  auto kem=CryptoPQ::kem_encaps(view);Clean clearShared{kem.second.data(),kem.second.size()};
  Output o;o.kind=AmountKind::Hidden;o.unlockHeight=unlock;o.kemCt=kem.first;Opening opening;opening.amount=amount;opening.subaddress=subaddress;
  secure_random_bytes(opening.rho.data(),opening.rho.size());o.spendCommit=CryptoPQ::spendCommit(spend,opening.rho);
  auto ctx=context(o,chain,inputs,index);auto seed=derive(kem.second,ctx,true);Clean clearSeed{seed.data(),seed.size()};
  if(!sample(seed,opening.mask) || xds_cpq_commit(amount,opening.mask.data(),opening.mask.size(),o.commitment.data(),o.commitment.size())!=XDS_CPQ_OK)throw std::runtime_error("compact mask generation failed");
  Secret<48> plain;std::copy(opening.rho.begin(),opening.rho.end(),plain.bytes.begin());put(plain.bytes.data()+32,subaddress,8);put(plain.bytes.data()+40,amount,8);
  auto key=derive(kem.second,ctx,false);Clean clearKey{key.data(),key.size()};auto ad=aad(o,ctx);
  o.payload=CryptoPQ::aead_encrypt(key,CryptoPQ::AeadNonce{},ad.data(),ad.size(),plain.bytes.data(),plain.bytes.size());
  Opening check;if(!recover(o,kem.second,spend,ctx,check) || check.amount!=amount || check.subaddress!=subaddress || check.rho!=opening.rho || check.mask!=opening.mask)throw std::runtime_error("compact delivery self-check failed");
  sender=opening;return o;
}
bool scanHiddenOutput(const Output& o,const CryptoPQ::KemSecretKey& view,const CryptoPQ::DsaPublicKey& spend,
 const CryptoPQ::Hash256& chain,const std::vector<CryptoPQ::InputRef>& inputs,uint32_t index,Opening& out){
  return scanHiddenOutput(o, view, spend, chain, inputs, index, out, nullptr);
}
bool scanHiddenOutput(const Output& o,const CryptoPQ::KemSecretKey& view,const CryptoPQ::DsaPublicKey& spend,
 const CryptoPQ::Hash256& chain,const std::vector<CryptoPQ::InputRef>& inputs,uint32_t index,Opening& out,DepositScan* deposits){
  if(inputs.empty() || inputs.size()>2 || index>=32 || o.kind!=AmountKind::Hidden || o.amount || o.payload.size()!=64)return false;
  auto ss=CryptoPQ::kem_decaps(view,o.kemCt);Clean clear{ss.data(),ss.size()};return recover(o,ss,spend,context(o,chain,inputs,index),out,deposits);
}
} // namespace CompactPQ
