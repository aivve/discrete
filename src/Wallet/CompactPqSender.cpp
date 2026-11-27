#include "CompactPqSender.h"
#ifdef DISCRETE_COMPACT_PQ
#include "CryptoNoteConfig.h"
#include "Common/SecureMemory.h"
#include "crypto_pq/PqSeed.h"
#include <algorithm>
#include <limits>
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "PqAddress.h"

namespace CryptoNote {
CompactPqSendResult buildCompactPqSend(const std::vector<CompactPqSpendInput>& available,
 const PqWalletKeys& keys,const PqSendRequest& request,bool publicRecipients){
  if(request.recipients.empty()||request.recipients.size()>32||request.unlockHeight||request.extra.size()>4096)
    throw std::runtime_error("compact payment requires 1 to 32 recipients, bounded extra and per-output locks");
  CompactPqSendResult result;
  // The floor depends on the final shape; price the largest one this request
  // can take (two inputs, every recipient plus change) so selection can never
  // land below it.
  const auto floor=parameters::compactPqFeeFloor(2,request.recipients.size()+1,request.extra.size());
  result.fee=request.explicitFee?request.explicitFee:floor;
  if(result.fee<floor)throw std::runtime_error("compact fee below consensus floor");
  for(const auto& output:request.recipients){
    if(!output.amount||output.amount>UINT64_MAX-result.sent)throw std::runtime_error("compact recipient amount outside range");
    result.sent+=output.amount;
  }
  if(result.fee>UINT64_MAX-result.sent)throw std::runtime_error("compact payment total overflow");
  const uint64_t target=result.sent+result.fee;
  std::vector<CompactPqSpendInput> sorted;
  for(const auto& input:available){
    if(!input.source.exists||!input.source.spendable)continue;
    if(!request.sourceBuckets.empty()&&std::find(request.sourceBuckets.begin(),request.sourceBuckets.end(),input.depositIndex)==request.sourceBuckets.end())continue;
    sorted.push_back(input);
  }
  std::stable_sort(sorted.begin(),sorted.end(),[](const auto& a,const auto& b){return a.opening.amount>b.opening.amount;});
  uint64_t sum=0;
  for(const auto& input:sorted){
    if(sum>=target||result.selected.size()==2)break;
    if(input.opening.amount>UINT64_MAX-sum)throw std::runtime_error("compact selected total overflow");
    sum+=input.opening.amount;result.selected.push_back(input);
  }
  if(sum<target)throw std::runtime_error("insufficient funds within the compact two-input limit");
  result.change=sum-target;
  // A public funding input followed by just one hidden output exposes its
  // amount by subtraction. Keep the ordinary two-output shape for a single
  // hidden recipient, including an encrypted zero change note on exact spends.
  const bool changeOutput=result.change||(!publicRecipients&&request.recipients.size()==1);
  if(request.recipients.size()+(changeOutput?1:0)>32)throw std::runtime_error("compact recipients plus change exceed 32 outputs");
  std::vector<CompactPqSendOutput> outputs;
  for(const auto& r:request.recipients)outputs.push_back({r,!publicRecipients});
  if(changeOutput){auto r=request.hasChangeDest?request.changeDest:PqSendOutput{keys.viewPub,keys.spendPub,0};r.amount=result.change;outputs.push_back({r,true});}
  std::vector<PqInputAuth> auth;
  for(const auto& input:result.selected){
    PqInputAuth a;
    if(request.scheme==PqDepositScheme::SingleKeyIndex||input.depositIndex==PQ_PRIMARY_DEPOSIT||input.depositIndex==PQ_UNATTRIBUTED_DEPOSIT){a.spendPub=keys.spendPub;a.spendSk=keys.spendSk;}
    else{auto derived=CryptoPQ::deriveDepositSpendKeys(keys.seedMaster,input.depositIndex);Tools::SecretLock clear(derived.second.data(),derived.second.size());a.spendPub=derived.first;a.spendSk=derived.second;}
    auth.push_back(a);
  }
  Crypto::Hash chain;std::copy(request.genesisId.begin(),request.genesisId.end(),chain.data);
  std::vector<CompactPQ::Opening> openings;
  result.tx=buildCompactPqTransaction(result.selected,outputs,auth,chain,result.fee,request.extra,&openings);
  const auto txid=getObjectHash(result.tx);
  for(size_t i=0;i<request.recipients.size();++i){
    const auto& r=request.recipients[i];
    CompactPqPaymentProof proof;proof.genesisId=request.genesisId;
    std::copy(txid.data,txid.data+32,proof.txid.begin());
    proof.spendAuthorityHash=pqSpendAuthorityHash(r.recipientSpendPub);
    proof.entries.push_back({static_cast<uint32_t>(i),openings.at(i)});
    if(verifyCompactPqPaymentProof(proof,request.genesisId,result.tx,
       ResolvedRecipient{r.recipientViewPub,r.recipientSpendPub,r.subaddrIndexT})!=r.amount)
      throw PqPaymentProofError("confidential payment proof final verification failed");
    result.proofs.push_back(std::move(proof));
  }
  return result;
}
SentPaymentRecord makeCompactPqSentRecord(const CompactPqSendResult& result,
 const std::vector<PqSendOutput>& recipients,const CryptoPQ::Hash256& genesis,bool testnet,
 const std::vector<std::string>& recipientAddresses){
  if(!recipientAddresses.empty()&&recipientAddresses.size()!=recipients.size())throw PqPaymentProofError("confidential recipient label count");
  if(result.proofs.size()!=recipients.size())throw PqPaymentProofError("confidential proof recipient count");
  SentPaymentRecord record;
  for(size_t i=0;i<recipients.size();++i){
    const auto& r=recipients[i];
    if(verifyCompactPqPaymentProof(result.proofs[i],genesis,result.tx,
        ResolvedRecipient{r.recipientViewPub,r.recipientSpendPub,r.subaddrIndexT})!=r.amount)
      throw PqPaymentProofError("confidential payment proof final verification failed");
    const auto address=recipientAddresses.empty()?encodePqAddress(makePqAddress(parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
        r.recipientViewPub,r.recipientSpendPub),pqBech32Hrp(testnet)):recipientAddresses[i];
    record.recipients.push_back({address,r.amount,encodeCompactPqPaymentProof(result.proofs[i],testnet)});
  }
  return record;
}
}
#endif
