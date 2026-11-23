#include "CompactPqValidation.h"
#include "CryptoNoteConfig.h"
#include "CryptoNoteTools.h"
#include "PqTxType.h"
#include "crypto_pq/PqDerive.h"
#include <algorithm>
#include <cstring>
#ifdef DISCRETE_COMPACT_PQ
#include "CompactPQ/transaction.h"
#endif

namespace CryptoNote { namespace {
bool fail(std::string* e,const char* text){if(e)*e=text;return false;}
bool shape(const Transaction& tx,bool complete,std::string* e){
  if(tx.version!=TRANSACTION_VERSION_1 || tx.txType!=TX_COMPACT_PQ || tx.unlockHeight!=0)
    return fail(e,"invalid compact family/version/unlock");
  if(tx.inputs.empty() || tx.inputs.size()>2 || tx.outputs.empty() || tx.outputs.size()>2 || tx.extra.size()>4096)
    return fail(e,"compact counts or extra outside limits");
  for(const auto& input:tx.inputs){
    if(input.type()!=typeid(PqInput))return fail(e,"compact input is not PQ");
    const auto& i=boost::get<PqInput>(input);
    if(i.authPub.size()!=PQ_AUTH_PUB_SIZE || i.rhoReveal.size()!=PQ_RHO_SIZE)return fail(e,"invalid PQ input fields");
  }
  for(const auto& out:tx.outputs){
    if(out.target.type()==typeid(PqCompactOutput)){
      const auto& o=boost::get<PqCompactOutput>(out.target);
      if(out.amount || o.kemCt.size()!=PQ_KEM_CIPHERTEXT_SIZE || o.encPayload.size()!=PQ_COMPACT_PAYLOAD_SIZE)
        return fail(e,"invalid compact output fields");
      unsigned bit=0;
      for(unsigned i=0;i<192;i++){
        unsigned value=0;for(unsigned b=0;b<14;b++,bit++)value|=((o.amountCommitment[bit/8]>>(bit%8))&1U)<<b;
        if(value>=12289)return fail(e,"noncanonical compact commitment");
      }
    }else if(out.target.type()==typeid(PqOutput)){
      const auto& o=boost::get<PqOutput>(out.target);
      if(!out.amount || o.kemCt.size()!=PQ_KEM_CIPHERTEXT_SIZE || o.encPayload.size()!=PQ_ENC_PAYLOAD_SIZE)
        return fail(e,"invalid public PQ output fields");
    }else return fail(e,"unsupported compact output type");
  }
  if(complete && (tx.compactProof.empty() || tx.compactProof.size()>PQ_COMPACT_MAX_PROOF_SIZE || tx.pqSignatures.size()!=tx.inputs.size()))
    return fail(e,"invalid compact proof or signature size");
  return true;
}
CryptoPQ::Hash256 prefixHash(const Transaction& tx,const Crypto::Hash& chain){
  static constexpr char tag[]="discrete-compact-pq-core-prefix-v1";
  auto prefix=toBinaryArray(static_cast<const TransactionPrefix&>(tx));
  BinaryArray bytes;bytes.insert(bytes.end(),tag,tag+sizeof(tag)-1);
  bytes.insert(bytes.end(),chain.data,chain.data+32);bytes.insert(bytes.end(),prefix.begin(),prefix.end());
  return CryptoPQ::sha3_256(bytes.data(),bytes.size());
}
#ifdef DISCRETE_COMPACT_PQ
bool statement(const Transaction& tx,const std::vector<CompactPqResolvedInput>& resolved,
               const Crypto::Hash& chain,xds_cpq_statement& result,std::string* e){
  if(!shape(tx,false,e) || resolved.size()!=tx.inputs.size())return fail(e,"compact input resolution shape mismatch");
  CompactPQ::Transaction native;native.fee=tx.compactFee;native.extra=tx.extra;
  for(const auto& i:tx.inputs)native.inputs.push_back(boost::get<PqInput>(i));
  for(const auto& out:tx.outputs){
    CompactPQ::Output o;o.amount=out.amount;o.unlockHeight=out.unlockHeight;
    if(out.target.type()==typeid(PqCompactOutput)){
      const auto& c=boost::get<PqCompactOutput>(out.target);o.kind=CompactPQ::AmountKind::Hidden;
      o.commitment=c.amountCommitment;std::copy(c.kemCt.begin(),c.kemCt.end(),o.kemCt.begin());
      std::copy(c.spendCommit.data,c.spendCommit.data+32,o.spendCommit.begin());o.payload=c.encPayload;
    }else{
      const auto& p=boost::get<PqOutput>(out.target);std::copy(p.kemCt.begin(),p.kemCt.end(),o.kemCt.begin());
      std::copy(p.spendCommit.data,p.spendCommit.data+32,o.spendCommit.begin());o.payload=p.encPayload;
    }
    native.outputs.push_back(std::move(o));
  }
  std::vector<CompactPQ::ResolvedInput> refs;
  for(const auto& r:resolved){
    CompactPQ::ResolvedInput v;std::copy(r.prevTxid.data,r.prevTxid.data+32,v.ref.prevTxid.begin());v.ref.prevOutIndex=r.prevOutIndex;
    v.exists=r.exists;v.spendable=r.spendable;v.amount=r.output.amount;
    if(r.output.target.type()==typeid(PqCompactOutput)){
      const auto& o=boost::get<PqCompactOutput>(r.output.target);v.kind=CompactPQ::AmountKind::Hidden;v.commitment=o.amountCommitment;
      std::copy(o.spendCommit.data,o.spendCommit.data+32,v.spendCommit.begin());
    }else if(r.output.target.type()==typeid(PqOutput)){
      const auto& o=boost::get<PqOutput>(r.output.target);std::copy(o.spendCommit.data,o.spendCommit.data+32,v.spendCommit.begin());
    }else if(r.output.target.type()==typeid(CoinbaseOutput)){
      const auto& o=boost::get<CoinbaseOutput>(r.output.target);std::copy(o.spendCommit.data,o.spendCommit.data+32,v.spendCommit.begin());
    }else return fail(e,"unsupported resolved output type");
    refs.push_back(v);
  }
  CryptoPQ::Hash256 chainBytes;std::copy(chain.data,chain.data+32,chainBytes.begin());
  if(!CompactPQ::makeStatement(native,refs,chainBytes,result,e))return false;
  // Bind the actual Core prefix, including its version, subtype and explicit fee.
  const auto hash=prefixHash(tx,chain);std::copy(hash.begin(),hash.end(),result.prefix_hash);return true;
}
#endif
} // namespace
bool compactPqSupported(){
#ifdef DISCRETE_COMPACT_PQ
  return true;
#else
  return false;
#endif
}
bool checkCompactPqSemantic(const Transaction& tx,std::string* e){
  if(!compactPqSupported())return fail(e,"compact backend not built");
  if(!shape(tx,true,e))return false;
  if(toBinaryArray(tx).size()>65536)return fail(e,"compact transaction too large");
  return true;
}
bool compactPqSigningDigest(const Transaction& tx,const Crypto::Hash& chain,size_t index,CryptoPQ::Hash256& digest){
  if(!shape(tx,false,nullptr) || index>=tx.inputs.size() || tx.compactProof.empty() || tx.compactProof.size()>PQ_COMPACT_MAX_PROOF_SIZE)return false;
  static constexpr char tag[]="discrete-compact-pq-core-sign-v1";
  BinaryArray b;b.insert(b.end(),tag,tag+sizeof(tag)-1);auto prefix=prefixHash(tx,chain);b.insert(b.end(),prefix.begin(),prefix.end());
  const uint32_t n=static_cast<uint32_t>(tx.compactProof.size());
  for(unsigned i=0;i<4;i++)b.push_back(static_cast<uint8_t>(n>>(8*i)));
  b.insert(b.end(),tx.compactProof.begin(),tx.compactProof.end());
  for(unsigned i=0;i<4;i++)b.push_back(static_cast<uint8_t>(index>>(8*i)));
  digest=CryptoPQ::sha3_256(b.data(),b.size());return true;
}
bool checkCompactPqInputs(const Transaction& tx,const std::vector<CompactPqResolvedInput>& resolved,
 const Crypto::Hash& chain,uint64_t floor,CompactPqDelta& out,std::string* e){
#ifdef DISCRETE_COMPACT_PQ
  if(!checkCompactPqSemantic(tx,e) || tx.compactFee<floor)return fail(e,"compact shape or fee rejected");
  xds_cpq_statement s{};if(!statement(tx,resolved,chain,s,e))return false;
  CompactPqDelta delta;delta.publicIn=s.public_in;delta.publicOut=s.public_out;delta.fee=s.fee;
  for(size_t j=0;j<tx.inputs.size();j++){
    const auto& i=boost::get<PqInput>(tx.inputs[j]);CryptoPQ::DsaPublicKey key;CryptoPQ::Rho rho;CryptoPQ::Hash256 ref,digest;
    std::copy(i.authPub.begin(),i.authPub.end(),key.begin());std::copy(i.rhoReveal.begin(),i.rhoReveal.end(),rho.begin());
    std::copy(i.prevTxid.data,i.prevTxid.data+32,ref.begin());
    if(!compactPqSigningDigest(tx,chain,j,digest) || !CryptoPQ::dsa_verify(key,digest.data(),digest.size(),tx.pqSignatures[j]))return fail(e,"compact ML-DSA signature rejected");
    auto nf=CryptoPQ::nullifier(key,rho,ref,i.prevOutIndex);Crypto::Hash hash;std::copy(nf.begin(),nf.end(),hash.data);delta.nullifiers.push_back(hash);
  }
  if(xds_cpq_verify(&s,tx.compactProof.data(),tx.compactProof.size())!=XDS_CPQ_OK)return fail(e,"compact amount proof rejected");
  out=std::move(delta);return true;
#else
  return fail(e,"compact backend not built");
#endif
}
bool compactPqNextReserve(uint64_t current,const CompactPqDelta& d,uint64_t& next){
#ifdef DISCRETE_COMPACT_PQ
  CompactPQ::CheckedTransfer t;t.publicIn=d.publicIn;t.publicOut=d.publicOut;t.fee=d.fee;
  return CompactPQ::nextPoolReserve(current,t,next);
#else
  return false;
#endif
}
#ifdef DISCRETE_COMPACT_PQ
bool makeCompactPqProof(Transaction& tx,const std::vector<CompactPqResolvedInput>& resolved,
 const Crypto::Hash& chain,const xds_cpq_witness& witness,const uint8_t coins[32],std::string* e){
  xds_cpq_statement s{};if(!statement(tx,resolved,chain,s,e))return false;
  std::vector<uint8_t> proof(PQ_COMPACT_MAX_PROOF_SIZE);size_t size=0;
  if(xds_cpq_prove(&s,&witness,coins,proof.data(),proof.size(),&size)!=XDS_CPQ_OK)return fail(e,"compact proof construction failed");
  proof.resize(size);tx.compactProof=std::move(proof);tx.pqSignatures.clear();return true;
}
#endif
} // namespace CryptoNote
