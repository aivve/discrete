#include "CompactPQ/transaction.h"
#include "CompactPQ/delivery.h"
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>

using namespace CompactPQ;
static unsigned checks=0;
static uint64_t reserve=0;
#define CHECK(x) do { ++checks; if(!(x)){std::cerr<<"check failed at "<<__LINE__<<": " #x "\n";std::exit(1);} } while(0)
using Mask=std::array<int16_t,XDS_CPQ_MASK_COEFFS>;
struct Coin { ResolvedInput resolved; CryptoPQ::Rho rho{}; uint64_t amount; Mask mask{}; };
static CryptoPQ::Hash256 chain{{71}};
static auto keys=CryptoPQ::dsa_keygen_from_seed(CryptoPQ::DsaKeypairSeed{{53}});
static auto view=CryptoPQ::kem_keygen_from_seed(CryptoPQ::KemKeypairSeed{{67}});
static Mask mask(unsigned id){Mask m{};for(size_t i=0;i<m.size();i++)m[i]=static_cast<int16_t>((i+id)%5)-2;return m;}
static Coin funding(uint64_t amount,unsigned id){
  Coin c{};c.amount=amount;c.rho[0]=static_cast<uint8_t>(id);c.resolved.ref.prevTxid[0]=static_cast<uint8_t>(id);
  c.resolved.ref.prevOutIndex=id;c.resolved.exists=c.resolved.spendable=true;c.resolved.amount=amount;
  c.resolved.spendCommit=CryptoPQ::spendCommit(keys.first,c.rho);return c;
}
static CryptoNote::PqInput input(const Coin& c){CryptoNote::PqInput i{};
  std::memcpy(i.prevTxid.data,c.resolved.ref.prevTxid.data(),32);i.prevOutIndex=c.resolved.ref.prevOutIndex;
  i.authPub.assign(keys.first.begin(),keys.first.end());i.rhoReveal.assign(c.rho.begin(),c.rho.end());return i;}
static Output output(uint64_t amount,unsigned id,bool hidden){Output o{};o.kind=hidden?AmountKind::Hidden:AmountKind::Public;
  o.amount=hidden?0:amount;o.payload.resize(hidden?64:56,static_cast<uint8_t>(id));o.kemCt[0]=static_cast<uint8_t>(id);
  CryptoPQ::Rho r{};r[0]=static_cast<uint8_t>(id);o.spendCommit=CryptoPQ::spendCommit(keys.first,r);
  if(hidden){auto m=mask(id);CHECK(xds_cpq_commit(amount,m.data(),m.size(),o.commitment.data(),o.commitment.size())==XDS_CPQ_OK);}return o;}
struct Built {Transaction tx;std::vector<Coin> coins;std::vector<uint8_t> wire;};
static Built transfer(const std::vector<Coin>& inputs,const std::vector<uint64_t>& amounts,const std::vector<bool>& hidden,unsigned id){
  Built b;std::vector<ResolvedInput> resolved;std::vector<CryptoPQ::InputRef> refs;
  std::vector<Opening> recovered(amounts.size());xds_cpq_witness w{};unsigned inSlot=0,outSlot=2;
  for(const auto& c:inputs){b.tx.inputs.push_back(input(c));resolved.push_back(c.resolved);
    if(c.resolved.kind==AmountKind::Hidden){w.amounts[inSlot]=c.amount;std::copy(c.mask.begin(),c.mask.end(),w.masks[inSlot++]);}}
  for(const auto& c:inputs)refs.push_back(c.resolved.ref);
  b.tx.fee=1;
  for(size_t j=0;j<amounts.size();j++){
    if(hidden[j]){
      Opening sender;uint64_t subaddress=j?std::numeric_limits<uint64_t>::max():44;
      b.tx.outputs.push_back(makeHiddenOutput(view.first,keys.first,chain,refs,j,0,amounts[j],subaddress,sender));
      CHECK(scanHiddenOutput(b.tx.outputs.back(),view.second,keys.first,chain,refs,j,recovered[j]));
      static const auto other = CryptoPQ::dsa_keygen_from_seed(CryptoPQ::DsaKeypairSeed{{17}}).first;
      const std::vector<CryptoPQ::DsaPublicKey> issued{other, keys.first};
      DepositScan deposits{issued, std::nullopt};
      Opening aggregate;
      CHECK(scanHiddenOutput(b.tx.outputs.back(), view.second, other, chain, refs, j, aggregate, &deposits));
      CHECK(deposits.matchedIndex == 1 && aggregate.rho == recovered[j].rho && aggregate.mask == recovered[j].mask);
      CHECK(scanHiddenOutput(b.tx.outputs.back(), view.second, keys.first, chain, refs, j, aggregate, &deposits));
      CHECK(!deposits.matchedIndex && aggregate.amount == recovered[j].amount);
      CHECK(recovered[j].amount==amounts[j]);CHECK(recovered[j].subaddress==subaddress);
      CHECK(recovered[j].mask==sender.mask && recovered[j].rho==sender.rho);
      w.amounts[outSlot]=amounts[j];std::copy(sender.mask.begin(),sender.mask.end(),w.masks[outSlot++]);
      auto wrongChain=chain;wrongChain[0]^=1;Opening unchanged;unchanged.amount=777;
      CHECK(!scanHiddenOutput(b.tx.outputs.back(),view.second,keys.first,wrongChain,refs,j,unchanged));CHECK(unchanged.amount==777);
      CHECK(!scanHiddenOutput(b.tx.outputs.back(),view.second,keys.first,chain,refs,j^1,unchanged));
      auto tampered=b.tx.outputs.back();tampered.commitment[0]^=1;
      CHECK(!scanHiddenOutput(tampered,view.second,keys.first,chain,refs,j,unchanged));
    }else b.tx.outputs.push_back(output(amounts[j],id+j,false));
  }
  xds_cpq_statement s{};std::string error;CHECK(makeStatement(b.tx,resolved,chain,s,&error));
  b.tx.proof.resize(XDS_CPQ_MAX_PROOF);size_t length=0;uint8_t coins[32]={static_cast<uint8_t>(id)};
  CHECK(xds_cpq_prove(&s,&w,coins,b.tx.proof.data(),b.tx.proof.size(),&length)==XDS_CPQ_OK);b.tx.proof.resize(length);
  for(size_t i=0;i<inputs.size();i++){CryptoPQ::Hash256 digest;CHECK(signingDigest(b.tx,chain,i,digest));b.tx.signatures.push_back(CryptoPQ::dsa_sign(keys.second,digest.data(),digest.size()));}
  CheckedTransfer checked;CHECK(verifyTransfer(b.tx,resolved,chain,1,checked,&error));CHECK(checked.nullifiers.size()==inputs.size());
  uint64_t next=0;CHECK(nextPoolReserve(reserve,checked,next));reserve=next;
  CHECK(encode(b.tx,b.wire));Transaction decoded;CHECK(decode(b.wire.data(),b.wire.size(),decoded));
  std::vector<uint8_t> again;CHECK(encode(decoded,again));CHECK(again==b.wire);CHECK(verifyTransfer(decoded,resolved,chain,1,checked));
  const auto txid=CryptoPQ::sha3_256(b.wire.data(),b.wire.size());
  for(size_t j=0;j<amounts.size();j++){Coin c{};c.amount=amounts[j];
    if(hidden[j]){c.rho=recovered[j].rho;c.mask=recovered[j].mask;}else c.rho[0]=static_cast<uint8_t>(id+j);
    c.resolved.ref={txid,static_cast<uint32_t>(j)};c.resolved.exists=c.resolved.spendable=true;
    const auto& o=b.tx.outputs[j];c.resolved.kind=o.kind;c.resolved.amount=o.amount;c.resolved.commitment=o.commitment;c.resolved.spendCommit=o.spendCommit;b.coins.push_back(c);}
  auto wrongChain=chain;wrongChain[0]^=1;CHECK(!verifyTransfer(b.tx,resolved,wrongChain,1,checked));
  auto stale=resolved;stale[0].spendable=false;checked.fee=777;CHECK(!verifyTransfer(b.tx,stale,chain,1,checked));CHECK(checked.fee==777);
  CHECK(verifyTransfer(b.tx,resolved,chain,1,checked));CHECK(!verifyTransfer(b.tx,resolved,chain,2,checked));
  auto wrong=resolved;wrong[0].ref.prevOutIndex++;CHECK(!makeStatement(b.tx,wrong,chain,s));
  auto changed=b.tx;changed.outputs[0].unlockHeight++;CHECK(!verifyTransfer(changed,resolved,chain,1,checked));
  changed=b.tx;changed.outputs[0].payload[0]^=1;CHECK(!verifyTransfer(changed,resolved,chain,1,checked));
  changed=b.tx;changed.inputs[0].prevOutIndex++;wrong=resolved;wrong[0].ref.prevOutIndex++;CHECK(!verifyTransfer(changed,wrong,chain,1,checked));
  changed=b.tx;changed.signatures[0][0]^=1;CHECK(!verifyTransfer(changed,resolved,chain,1,checked));
  if(inputs.size()==2){changed=b.tx;std::swap(changed.signatures[0],changed.signatures[1]);CHECK(!verifyTransfer(changed,resolved,chain,1,checked));
    changed.inputs[1]=changed.inputs[0];wrong=resolved;wrong[1]=wrong[0];CHECK(!makeStatement(changed,wrong,chain,s));}
  std::cout<<"{\"inputs\":"<<inputs.size()<<",\"outputs\":"<<amounts.size()<<",\"proof_bytes\":"<<length<<",\"transaction_bytes\":"<<b.wire.size()<<",\"passed\":true}\n";
  return b;
}
int main(){
  auto deposit=transfer({funding(100,1)},{70,29},{true,true},10);
  auto payment=transfer({deposit.coins[0]},{40,29},{true,true},20);
  auto mixed=transfer({payment.coins[0],funding(20,2)},{50,9},{true,false},30);
  auto withdraw=transfer({mixed.coins[0]},{49},{false},40);
  auto merge=transfer({payment.coins[1],deposit.coins[1]},{30,27},{true,true},50);
  CHECK(reserve==57); // remaining hidden coins are exactly 30 + 27.
  CheckedTransfer delta{};uint64_t next=777;delta.publicOut=1;
  CHECK(!nextPoolReserve(0,delta,next));CHECK(next==777);
  delta.publicIn=2;delta.publicOut=0;CHECK(!nextPoolReserve(std::numeric_limits<uint64_t>::max(),delta,next));
  delta.publicIn=std::numeric_limits<uint64_t>::max();delta.publicOut=std::numeric_limits<uint64_t>::max();delta.fee=1;
  CHECK(nextPoolReserve(57,delta,next));CHECK(next==56);
  // Every incomplete envelope must reject and leave the caller's result intact.
  Transaction sentinel;sentinel.fee=123;
  for(size_t n=0;n<merge.wire.size();n++){CHECK(!decode(merge.wire.data(),n,sentinel));CHECK(sentinel.fee==123);}
  auto trailing=merge.wire;trailing.push_back(0);CHECK(!decode(trailing.data(),trailing.size(),sentinel));
  CHECK(!decode(nullptr,0,sentinel));
  auto invalid=merge.tx;invalid.outputs[0].amount=1;std::vector<uint8_t> retained{7};CHECK(!encode(invalid,retained));CHECK(retained==std::vector<uint8_t>{7});
  auto a=funding(std::numeric_limits<uint64_t>::max(),3),b=funding(1,4);Transaction overflow;
  overflow.inputs={input(a),input(b)};overflow.outputs={output(0,60,true)};xds_cpq_statement statement{};
  CHECK(!makeStatement(overflow,{a.resolved,b.resolved},chain,statement));
  std::cout<<"{\"transfers\":5,\"checks\":"<<checks<<",\"decoder_truncations\":"<<merge.wire.size()<<",\"passed\":true}\n";
}
