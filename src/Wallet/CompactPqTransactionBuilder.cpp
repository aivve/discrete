#include "CompactPqTransactionBuilder.h"
#ifdef DISCRETE_COMPACT_PQ
#include "PqTxType.h"
#include "Common/SecureMemory.h"
#include "crypto_pq/PqOutputBuilder.h"
#include "crypto/random.h"
#include <limits>
#include <stdexcept>

namespace CryptoNote { namespace {
CryptoPQ::Hash256 network(const Crypto::Hash& h){CryptoPQ::Hash256 r;std::copy(h.data,h.data+32,r.begin());return r;}
std::vector<CryptoPQ::InputRef> references(const TransactionPrefix& tx){
  std::vector<CryptoPQ::InputRef> refs;
  for(const auto& input:tx.inputs){
    if(input.type()!=typeid(PqInput))throw std::runtime_error("compact input type");
    const auto& i=boost::get<PqInput>(input);CryptoPQ::InputRef r{};
    std::copy(i.prevTxid.data,i.prevTxid.data+32,r.prevTxid.begin());r.prevOutIndex=i.prevOutIndex;refs.push_back(r);
  }
  return refs;
}
void addAmount(uint64_t& sum,uint64_t amount){
  if(amount>std::numeric_limits<uint64_t>::max()-sum)throw std::runtime_error("compact amount total overflow");sum+=amount;
}
}
Transaction buildCompactPqTransaction(const std::vector<CompactPqSpendInput>& inputs,
 const std::vector<CompactPqSendOutput>& outputs,const std::vector<PqInputAuth>& auth,
 const Crypto::Hash& chain,uint64_t fee,const std::vector<uint8_t>& extra,
 std::vector<CompactPQ::Opening>* senderOpenings){
  if(inputs.empty()||inputs.size()>2||outputs.empty()||outputs.size()>32||auth.size()!=inputs.size()||extra.size()>4096)
    throw std::runtime_error("compact transaction counts outside limits");
  Transaction tx{};tx.version=TRANSACTION_VERSION_1;tx.txType=TX_COMPACT_PQ;tx.compactFee=fee;tx.extra=extra;
  xds_cpq_witness witness{};Tools::SecretLock clearWitness(&witness,sizeof(witness));
  std::vector<CompactPqResolvedInput> resolved;uint64_t sumIn=0,sumOut=fee;
  // The statement packs hidden notes densely within each side. Wire positions
  // still bind delivery and signatures, but are not witness slot numbers when
  // public and hidden records are mixed.
  size_t hiddenInputs=0,hiddenOutputs=0;
  std::vector<CompactPQ::Opening> generatedOpenings;
  for(size_t j=0;j<inputs.size();j++){
    const auto& in=inputs[j];const auto& source=in.source;
    if(!source.exists||!source.spendable)throw std::runtime_error("compact input unavailable");
    const bool hidden=source.output.target.type()==typeid(PqCompactOutput);
    addAmount(sumIn,hidden?in.opening.amount:source.output.amount);
    if(hidden){const auto slot=hiddenInputs++;witness.amounts[slot]=in.opening.amount;std::copy(in.opening.mask.begin(),in.opening.mask.end(),witness.masks[slot]);}
    PqInput pi{};pi.prevTxid=source.prevTxid;pi.prevOutIndex=source.prevOutIndex;
    pi.authPub.assign(auth[j].spendPub.begin(),auth[j].spendPub.end());pi.rhoReveal.assign(in.opening.rho.begin(),in.opening.rho.end());
    tx.inputs.push_back(std::move(pi));resolved.push_back(source);
  }
  // Hidden zero notes are permitted by the range relation and pad exact spends.
  // User recipient amounts are still required to be positive by the sender.
  for(const auto& out:outputs){if(!out.hidden&&!out.recipient.amount)throw std::runtime_error("zero public payment");addAmount(sumOut,out.recipient.amount);}
  if(sumIn!=sumOut)throw std::runtime_error("compact inputs must equal outputs plus fee");
  const auto refs=references(tx);const auto net=network(chain);const auto ih=CryptoPQ::inputsHash(refs);
  for(size_t j=0;j<outputs.size();j++){
    const auto& requested=outputs[j];const auto& r=requested.recipient;TransactionOutput out{};out.unlockHeight=r.unlockHeight;
    if(requested.hidden){
      CompactPQ::Opening opening;auto generated=CompactPQ::makeHiddenOutput(r.recipientViewPub,r.recipientSpendPub,net,refs,j,r.unlockHeight,r.amount,r.subaddrIndexT,opening);
      PqCompactOutput o;o.amountCommitment=generated.commitment;o.kemCt.assign(generated.kemCt.begin(),generated.kemCt.end());o.encPayload=generated.payload;
      std::copy(generated.spendCommit.begin(),generated.spendCommit.end(),o.spendCommit.data);out.target=std::move(o);
      const auto slot=2+hiddenOutputs++;
      witness.amounts[slot]=r.amount;std::copy(opening.mask.begin(),opening.mask.end(),witness.masks[slot]);
      if(senderOpenings)generatedOpenings.push_back(opening);
    }else{
      // Public withdrawals use the established PqOutput delivery convention so
      // existing wallets can receive and subsequently spend them as TX_PQ.
      auto built=CryptoPQ::buildPqOutput(r.recipientViewPub,r.recipientSpendPub,ih,j,r.amount,r.subaddrIndexT);
      PqOutput o;o.kemCt.assign(built.kemCt.begin(),built.kemCt.end());o.encPayload=built.encPayload;
      std::copy(built.spendCommit.begin(),built.spendCommit.end(),o.spendCommit.data);out.amount=r.amount;out.target=std::move(o);
      if(senderOpenings){CompactPQ::Opening opening;opening.amount=r.amount;opening.rho=built.rho;generatedOpenings.push_back(opening);}
    }
    tx.outputs.push_back(std::move(out));
  }
  uint8_t coins[32];Tools::SecretLock clearCoins(coins,sizeof(coins));Random::randomBytes(sizeof(coins),coins);
  std::string error;if(!makeCompactPqProof(tx,resolved,chain,witness,coins,&error))throw std::runtime_error(error);
  for(size_t j=0;j<inputs.size();j++){
    CryptoPQ::Hash256 digest;if(!compactPqSigningDigest(tx,chain,j,digest))throw std::runtime_error("compact signing digest");
    tx.pqSignatures.push_back(CryptoPQ::dsa_sign(auth[j].spendSk,digest.data(),digest.size()));
  }
  // Self-check the final wire transcript before allowing a caller to relay it.
  CompactPqDelta checked;if(!checkCompactPqInputs(tx,resolved,chain,fee,checked,&error))throw std::runtime_error(error);
  if(senderOpenings)*senderOpenings=std::move(generatedOpenings);
  return tx;
}
bool scanCompactPqOutput(const TransactionPrefix& tx,uint32_t index,const CryptoPQ::KemSecretKey& view,
 const CryptoPQ::DsaPublicKey& spend,const Crypto::Hash& chain,CompactPQ::Opening& opening){
  return scanCompactPqOutput(tx, index, view, spend, chain, opening, nullptr);
}
bool scanCompactPqOutput(const TransactionPrefix& tx,uint32_t index,const CryptoPQ::KemSecretKey& view,
 const CryptoPQ::DsaPublicKey& spend,const Crypto::Hash& chain,CompactPQ::Opening& opening,CompactPQ::DepositScan* deposits){
  if(tx.version!=TRANSACTION_VERSION_1||tx.txType!=TX_COMPACT_PQ||tx.inputs.empty()||tx.inputs.size()>2||tx.outputs.empty()||tx.outputs.size()>32||index>=tx.outputs.size())return false;
  const auto& out=tx.outputs[index];if(out.amount||out.target.type()!=typeid(PqCompactOutput))return false;
  const auto& p=boost::get<PqCompactOutput>(out.target);
  if(p.kemCt.size()!=PQ_KEM_CIPHERTEXT_SIZE||p.encPayload.size()!=PQ_COMPACT_PAYLOAD_SIZE)return false;
  for(const auto& i:tx.inputs)if(i.type()!=typeid(PqInput))return false;
  CompactPQ::Output native;native.kind=CompactPQ::AmountKind::Hidden;native.unlockHeight=out.unlockHeight;native.commitment=p.amountCommitment;
  std::copy(p.kemCt.begin(),p.kemCt.end(),native.kemCt.begin());std::copy(p.spendCommit.data,p.spendCommit.data+32,native.spendCommit.begin());native.payload=p.encPayload;
  return CompactPQ::scanHiddenOutput(native,view,spend,network(chain),references(tx),index,opening,deposits);
}
}
#endif
