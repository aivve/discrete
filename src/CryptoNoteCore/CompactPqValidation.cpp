#include "CompactPqValidation.h"
#include "CryptoNoteConfig.h"
#include "CryptoNoteTools.h"
#include "PqTxType.h"
#include "crypto_pq/PqDerive.h"
#include <algorithm>
#include <cstring>
#include <future>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#ifdef DISCRETE_COMPACT_PQ
#include "CompactPQ/transaction.h"
#endif

namespace CryptoNote { namespace {
bool fail(std::string* e,const char* text){if(e)*e=text;return false;}
bool shape(const Transaction& tx,bool complete,std::string* e){
  if(tx.version!=TRANSACTION_VERSION_1 || tx.txType!=TX_COMPACT_PQ || tx.unlockHeight!=0)
    return fail(e,"invalid compact family/version/unlock");
  if(tx.inputs.empty() || tx.inputs.size()>PQ_COMPACT_MAX_INPUTS || tx.outputs.empty() || tx.outputs.size()>PQ_COMPACT_MAX_OUTPUTS || tx.extra.size()>4096)
    return fail(e,"compact counts or extra outside limits");
  for(const auto& input:tx.inputs){
    if(input.type()!=typeid(PqInput))return fail(e,"compact input is not PQ");
    const auto& i=boost::get<PqInput>(input);
    // Grouped authorization (tag 0x13) is not part of this family: every
    // compact input carries its own key and its own signature.
    if(i.keyRef!=PQ_NO_KEY_REF)return fail(e,"compact input must carry its own key");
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
// Mempool, block and wallet validation share the pure (statement, proof)
// verdict. The key is SHA3-256 over a domain tag and the complete
// statement serialization (counts, public aggregates, fee, the Core
// prefix_hash -- which binds version, inputs, outputs and extra -- and every
// commitment slot, active and inactive) plus the proof length and bytes; the
// parameter set is a function of the counts inside the key and the proof's
// own domain binds the parameter-set digest, so no distinct statement or
// proof can alias a cached entry. Signatures, nullifiers and the reserve
// delta are recomputed on every call.
thread_local uint64_t g_compactVerificationWork=0;
// Returns the verifier's verdict. Only XDS_CPQ_INVALID_PROOF is a fact about
// the proof; anything else (an unsupported environment, an init failure) is a
// fact about this node, so it is neither cached nor held against the sender.
xds_cpq_result compactProofVerifiedOnce(const xds_cpq_statement& s,const std::vector<uint8_t>& proof){
  static constexpr size_t cacheCapacity=1024;
  static std::mutex cacheMutex;
  static std::list<std::string> cacheOrder;
  static std::unordered_map<std::string,std::list<std::string>::iterator> cacheIndex;
  static std::unordered_set<std::string> badIndex;
  static std::list<std::string> badOrder;
  static std::unordered_map<std::string,std::shared_future<xds_cpq_result>> inFlight;
  std::vector<uint8_t> keyMaterial;
  keyMaterial.reserve(64+XDS_CPQ_MAX_NOTES*XDS_CPQ_COMMIT_BYTES+proof.size());
  static constexpr char keyTag[]="discrete-compact-pq-verify-once-v1";
  keyMaterial.insert(keyMaterial.end(),keyTag,keyTag+sizeof(keyTag)-1);
  keyMaterial.push_back(s.input_count);keyMaterial.push_back(s.output_count);
  for(uint64_t v:{s.public_in,s.public_out,s.fee})
    for(unsigned i=0;i<8;i++)keyMaterial.push_back(static_cast<uint8_t>(v>>(8*i)));
  keyMaterial.insert(keyMaterial.end(),s.prefix_hash,s.prefix_hash+32);
  for(const auto& c:s.commitments)keyMaterial.insert(keyMaterial.end(),c,c+XDS_CPQ_COMMIT_BYTES);
  const uint64_t proofSize=proof.size();
  for(unsigned i=0;i<8;i++)keyMaterial.push_back(static_cast<uint8_t>(proofSize>>(8*i)));
  keyMaterial.insert(keyMaterial.end(),proof.begin(),proof.end());
  const auto digest=CryptoPQ::sha3_256(keyMaterial.data(),keyMaterial.size());
  const std::string key(reinterpret_cast<const char*>(digest.data()),digest.size());
  std::packaged_task<xds_cpq_result()> verify;
  std::shared_future<xds_cpq_result> result;
  {
    std::lock_guard<std::mutex> lock(cacheMutex);
    const auto it=cacheIndex.find(key);
    if(it!=cacheIndex.end()){
      cacheOrder.splice(cacheOrder.begin(),cacheOrder,it->second);
      return XDS_CPQ_OK;
    }
    if(badIndex.count(key))return XDS_CPQ_INVALID_PROOF;
    const auto active = inFlight.find(key);
    if (active != inFlight.end()) {
      result = active->second;
    } else {
      verify = std::packaged_task<xds_cpq_result()>([&] {
        g_compactVerificationWork += parameters::compactPqVerifyWeight(s.input_count, s.output_count);
        return xds_cpq_verify(&s, proof.data(), proof.size());
      });
      result = verify.get_future().share();
      inFlight.emplace(key, result);
    }
  }
  // Both verification and waiting run outside the cache mutex. Only the
  // thread doing the verification is charged for its work.
  if (!verify.valid()) return result.get();
  verify();

  std::lock_guard<std::mutex> lock(cacheMutex);
  inFlight.erase(key);
  const auto verdict = result.get(); // also propagates backend exceptions after unregistering
  if (verdict == XDS_CPQ_OK) {
    std::list<std::string> entry{key};
    cacheIndex.emplace(key, entry.begin());
    cacheOrder.splice(cacheOrder.begin(), entry);
    if (cacheOrder.size() > cacheCapacity) {
      cacheIndex.erase(cacheOrder.back());
      cacheOrder.pop_back();
    }
  } else if (verdict == XDS_CPQ_INVALID_PROOF) {
    std::list<std::string> entry{key};
    badIndex.insert(key);
    badOrder.splice(badOrder.end(), entry);
    if (badOrder.size() > parameters::COMPACT_PQ_BAD_PROOF_CACHE_SIZE) {
      badIndex.erase(badOrder.front());
      badOrder.pop_front();
    }
  }
  return verdict;
}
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
bool compactPqNodeReady(std::string* why){
#ifdef DISCRETE_COMPACT_PQ
  if(xds_cpq_environment_ok())return true;
  return fail(why,"the compact backend's MPFR is not thread-safe or failed to initialize");
#else
  return fail(why,"this build has no compact backend (BUILD_COMPACT_PQ is off)");
#endif
}
uint64_t compactPqVerifyWeightOf(const Transaction& tx){
  if(tx.version<TRANSACTION_VERSION_1 || tx.txType!=TX_COMPACT_PQ)return 0;
  return parameters::compactPqVerifyWeight(tx.inputs.size(),tx.outputs.size());
}
uint64_t compactPqBlobsVerifyWeight(const std::vector<BinaryArray>& blobs){
  uint64_t weight=0;
  for(const auto& blob:blobs){Transaction tx;if(fromBinaryArray(tx,blob))weight+=compactPqVerifyWeightOf(tx);}
  return weight;
}
uint64_t compactPqVerificationWork(){
#ifdef DISCRETE_COMPACT_PQ
  return g_compactVerificationWork;
#else
  return 0;
#endif
}
bool checkCompactPqSemantic(const Transaction& tx,std::string* e){
  if(!compactPqSupported())return fail(e,"compact backend not built");
  if(!shape(tx,true,e))return false;
  if(toBinaryArray(tx).size()>196608)return fail(e,"compact transaction too large");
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
 const Crypto::Hash& chain,uint64_t floor,CompactPqDelta& out,std::string* e,bool* proofRejected){
  if(proofRejected)*proofRejected=false;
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
  // Every input signature verified above, so a failure here was produced by
  // the owners of these outpoints (the signatures cover the proof bytes).
  const xds_cpq_result verdict=compactProofVerifiedOnce(s,tx.compactProof);
  if(verdict!=XDS_CPQ_OK){
    if(proofRejected)*proofRejected=verdict==XDS_CPQ_INVALID_PROOF;
    return fail(e,"compact amount proof rejected");
  }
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
uint64_t compactPqReserveCeiling(bool active,uint64_t moneySupply,uint64_t alreadyGeneratedCoins){
  return active?alreadyGeneratedCoins:moneySupply;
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
