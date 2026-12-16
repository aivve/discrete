#include "Rpc/CompactPqWorkBudget.h"
#include <gtest/gtest.h>
#include "CryptoNoteCore/CompactPqValidation.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/LMDBBlockchainDB.h"
#include "CompactPQ/delivery.h"
#include "PqTxType.h"
#include "Logging/ConsoleLogger.h"
#include <filesystem>
#include <chrono>
#include <future>
#include <iostream>
extern "C" {
#include <oqs/sig_ml_dsa.h>
}
#ifdef ERROR
#undef ERROR
#endif

using namespace CryptoNote;
namespace {
auto keys=CryptoPQ::dsa_keygen_from_seed(CryptoPQ::DsaKeypairSeed{{17}});
auto view=CryptoPQ::kem_keygen_from_seed(CryptoPQ::KemKeypairSeed{{35}});
Crypto::Hash chain{{67}};
struct Fixture {
  Transaction tx{};
  std::vector<CompactPqResolvedInput> resolved;
  std::vector<CompactPQ::Opening> openings;
};
Fixture deposit() {
  Fixture f;f.tx.version=TRANSACTION_VERSION_1;f.tx.txType=TX_COMPACT_PQ;f.tx.unlockHeight=0;f.tx.compactFee=1;
  PqInput in{};in.prevTxid.data[0]=51;in.prevOutIndex=2;
  CryptoPQ::Rho rho{{39}};in.authPub.assign(keys.first.begin(),keys.first.end());in.rhoReveal.assign(rho.begin(),rho.end());f.tx.inputs.push_back(in);
  CompactPqResolvedInput source;source.prevTxid=in.prevTxid;source.prevOutIndex=in.prevOutIndex;source.exists=source.spendable=true;
  source.output.amount=100;CoinbaseOutput publicOut{};auto sc=CryptoPQ::spendCommit(keys.first,rho);std::copy(sc.begin(),sc.end(),publicOut.spendCommit.data);source.output.target=publicOut;f.resolved.push_back(source);
  CryptoPQ::Hash256 network;std::copy(chain.data,chain.data+32,network.begin());CryptoPQ::InputRef ref{};std::copy(in.prevTxid.data,in.prevTxid.data+32,ref.prevTxid.begin());ref.prevOutIndex=in.prevOutIndex;
  xds_cpq_witness witness{};
  for(size_t i=0;i<2;i++){
    CompactPQ::Opening opening;const uint64_t amount=i?29:70;
    auto o=CompactPQ::makeHiddenOutput(view.first,keys.first,network,{ref},i,0,amount,i?UINT64_MAX:44,opening);
    PqCompactOutput target;target.amountCommitment=o.commitment;target.kemCt.assign(o.kemCt.begin(),o.kemCt.end());target.encPayload=o.payload;std::copy(o.spendCommit.begin(),o.spendCommit.end(),target.spendCommit.data);
    TransactionOutput out{};out.target=target;f.tx.outputs.push_back(out);f.openings.push_back(opening);
    witness.amounts[2+i]=amount;std::copy(opening.mask.begin(),opening.mask.end(),witness.masks[2+i]);
  }
  uint8_t coins[32]={29};std::string error;
  if(!makeCompactPqProof(f.tx,f.resolved,chain,witness,coins,&error))throw std::runtime_error(error);
  CryptoPQ::Hash256 digest;if(!compactPqSigningDigest(f.tx,chain,0,digest))throw std::runtime_error("digest");
  f.tx.pqSignatures.push_back(CryptoPQ::dsa_sign(keys.second,digest.data(),digest.size()));return f;
}
TEST(CompactCore,RealWireProofAndContext) {
  auto f=deposit();CompactPqDelta delta;std::string error;
  ASSERT_TRUE(checkCompactPqSemantic(f.tx,&error))<<error;
  ASSERT_TRUE(checkCompactPqInputs(f.tx,f.resolved,chain,1,delta,&error))<<error;
  EXPECT_EQ(delta.publicIn,100);EXPECT_EQ(delta.publicOut,0);EXPECT_EQ(delta.fee,1);
  auto bytes=toBinaryArray(f.tx);Transaction parsed;ASSERT_TRUE(fromBinaryArray(parsed,bytes));
  EXPECT_EQ(toBinaryArray(parsed),bytes);EXPECT_EQ(getObjectHash(parsed),getObjectHash(f.tx));
  EXPECT_TRUE(checkCompactPqInputs(parsed,f.resolved,chain,1,delta));
  uint64_t fee=0;EXPECT_TRUE(get_tx_fee(parsed,fee));EXPECT_EQ(fee,1);
  auto other=chain;other.data[0]^=1;EXPECT_FALSE(checkCompactPqInputs(parsed,f.resolved,other,1,delta));
  auto changed=parsed;changed.outputs[0].unlockHeight=1;EXPECT_FALSE(checkCompactPqInputs(changed,f.resolved,chain,1,delta));
  changed=parsed;changed.outputs[0].amount=1;EXPECT_FALSE(checkCompactPqSemantic(changed));
  // Grouped-auth key references (tag 0x13) stay out of the compact family.
  changed=parsed;boost::get<PqInput>(changed.inputs[0]).keyRef=0;EXPECT_FALSE(checkCompactPqSemantic(changed,&error));
  EXPECT_EQ(error,"compact input must carry its own key");
  auto unavailable=f.resolved;unavailable[0].spendable=false;delta.fee=777;
  EXPECT_FALSE(checkCompactPqInputs(parsed,unavailable,chain,1,delta));EXPECT_EQ(delta.fee,777);
  EXPECT_TRUE(checkCompactPqInputs(parsed,f.resolved,chain,1,delta));
  EXPECT_FALSE(checkCompactPqInputs(parsed,f.resolved,chain,2,delta));
  auto extra=bytes;extra.push_back(0);EXPECT_FALSE(fromBinaryArray(changed,extra));
  for(size_t size=0;size<bytes.size();size++){
    BinaryArray partial(bytes.begin(),bytes.begin()+size);Transaction incomplete;
    ASSERT_FALSE(fromBinaryArray(incomplete,partial))<<size;
  }
  std::cout<<"Core compact full transaction bytes: "<<bytes.size()<<"\n";
}
TEST(CompactCore,ConcurrentChecksShareProofWork) {
  const auto fixture = deposit();
  const auto check = [&] {
    CompactPqDelta delta;
    const auto before = compactPqVerificationWork();
    const bool accepted = checkCompactPqInputs(fixture.tx, fixture.resolved, chain, 1, delta);
    return std::make_pair(accepted && delta.publicIn == 100 && delta.fee == 1,
                          compactPqVerificationWork() - before);
  };
  std::promise<void> waiting, start;
  auto ready = start.get_future();
  auto worker = std::async(std::launch::async, [&] {
    waiting.set_value();
    ready.wait();
    return check();
  });
  waiting.get_future().wait();
  start.set_value();
  const auto first = check();
  const auto second = worker.get();
  ASSERT_TRUE(first.first);
  ASSERT_TRUE(second.first);
  EXPECT_EQ(first.second + second.second, compactPqVerifyWeightOf(fixture.tx));
  const auto cached = check();
  EXPECT_TRUE(cached.first);
  EXPECT_EQ(cached.second, 0u);
}
TEST(CompactCore,VerifyWeightFeeFloorAndFailedProofReplay) {
  using namespace parameters;
  EXPECT_EQ(compactPqVerifyWeight(1,1),1u);EXPECT_EQ(compactPqVerifyWeight(2,2),1u);
  EXPECT_EQ(compactPqVerifyWeight(2,4),2u);EXPECT_EQ(compactPqVerifyWeight(2,8),3u);
  EXPECT_EQ(compactPqVerifyWeight(2,16),7u);EXPECT_EQ(compactPqVerifyWeight(2,17),18u);
  EXPECT_EQ(compactPqVerifyWeight(2,32),18u);
  EXPECT_EQ(compactPqFeeFloor(2,2,0),MINIMUM_FEE);EXPECT_EQ(compactPqFeeFloor(2,32,0),18*MINIMUM_FEE);
  EXPECT_EQ(compactPqFeeFloor(1,1,4096),MINIMUM_FEE+pqTxExtraSurcharge(MINIMUM_FEE,4096));
  auto f=deposit();CompactPqDelta delta;std::string error;bool proofRejected=false;
  EXPECT_EQ(compactPqVerifyWeightOf(f.tx),1u);
  EXPECT_EQ(compactPqBlobsVerifyWeight({toBinaryArray(f.tx),toBinaryArray(f.tx),BinaryArray{1,2,3}}),2u);
  // Corrupt one proof byte and re-sign, so every signature passes and the
  // proof is what fails: that failure is attributable to the input owner.
  auto bad=f.tx;bad.compactProof[bad.compactProof.size()/2]^=1;
  for(size_t j=0;j<bad.inputs.size();j++){
    CryptoPQ::Hash256 digest;ASSERT_TRUE(compactPqSigningDigest(bad,chain,j,digest));
    bad.pqSignatures[j]=CryptoPQ::dsa_sign(keys.second,digest.data(),digest.size());
  }
  const auto before=compactPqVerificationWork();
  EXPECT_FALSE(checkCompactPqInputs(bad,f.resolved,chain,1,delta,&error,&proofRejected));
  EXPECT_TRUE(proofRejected);EXPECT_EQ(error,"compact amount proof rejected");
  EXPECT_EQ(compactPqVerificationWork()-before,1u);
  // A byte-identical replay is answered from the failure cache.
  EXPECT_FALSE(checkCompactPqInputs(bad,f.resolved,chain,1,delta,&error,&proofRejected));
  EXPECT_TRUE(proofRejected);EXPECT_EQ(compactPqVerificationWork()-before,1u);
  // A bad signature never reaches the proof and is not evidence against the owner.
  auto forged=bad;forged.pqSignatures[0][0]^=1;
  EXPECT_FALSE(checkCompactPqInputs(forged,f.resolved,chain,1,delta,&error,&proofRejected));
  EXPECT_FALSE(proofRejected);EXPECT_EQ(compactPqVerificationWork()-before,1u);
  EXPECT_TRUE(checkCompactPqInputs(f.tx,f.resolved,chain,1,delta,&error,&proofRejected))<<error;
  EXPECT_FALSE(proofRejected);
}
TEST(CompactCore,NodeReadyInACompactBuild) {
  std::string why;EXPECT_TRUE(compactPqNodeReady(&why))<<why;EXPECT_EQ(xds_cpq_environment_ok(),1);
}
TEST(CompactCore,ActivationDefaultAndBoundary) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  auto disabled=CurrencyBuilder(logger).currency();EXPECT_FALSE(disabled.compactPqActive(0));EXPECT_FALSE(disabled.compactPqActive(UINT32_MAX));
  EXPECT_FALSE(disabled.compactPqScheduled());
  // Public testnet: scheduled at its own height, unless a height is configured.
  auto testnet=CurrencyBuilder(logger).testnet(true).currency();
  EXPECT_EQ(testnet.compactPqActivationHeight(),parameters::PQ_COMPACT_ACTIVATION_HEIGHT_TESTNET);
  EXPECT_FALSE(testnet.compactPqActive(parameters::PQ_COMPACT_ACTIVATION_HEIGHT_TESTNET-1));
  EXPECT_TRUE(testnet.compactPqActive(parameters::PQ_COMPACT_ACTIVATION_HEIGHT_TESTNET));
  EXPECT_EQ(CurrencyBuilder(logger).testnet(true).compactPqActivationHeight(15).currency().compactPqActivationHeight(),15u);
  auto enabled=CurrencyBuilder(logger).compactPqActivationHeight(100).currency();
  EXPECT_FALSE(enabled.compactPqActive(99));EXPECT_TRUE(enabled.compactPqActive(100));EXPECT_TRUE(enabled.compactPqActive(101));
}
TEST(CompactCore,ReserveCeilingFollowsActivation) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency=CurrencyBuilder(logger).compactPqActivationHeight(100).currency();
  const uint64_t supply=currency.moneySupply(),issued=supply/2;
  // The comparison Blockchain::checkCompactPqInputs makes: next>ceiling rejects.
  const auto allowed=[&](uint32_t height,uint64_t next){
    return next<=compactPqReserveCeiling(currency.compactPqActive(height),supply,issued);
  };
  // Below activation the historical ceiling applies: a reserve above the
  // coins issued so far is still allowed, up to the full eventual emission.
  EXPECT_TRUE(allowed(99,issued+1));
  EXPECT_TRUE(allowed(99,supply));
  EXPECT_FALSE(allowed(99,supply+1));
  // From activation the reserve may not exceed the coins actually issued
  // through the parent block: at the bound passes, one atom above fails.
  EXPECT_TRUE(allowed(100,issued));
  EXPECT_FALSE(allowed(100,issued+1));
  EXPECT_TRUE(allowed(101,issued));
  EXPECT_FALSE(allowed(101,supply));
}
TEST(CompactCore,EmptyContextPreservesMldsaInteroperability) {
  const uint8_t message[3]={1,2,3},empty=0;
  auto signature=CryptoPQ::dsa_sign(keys.second,message,sizeof(message));
  EXPECT_EQ(OQS_SIG_ml_dsa_65_verify_with_ctx_str(message,sizeof(message),signature.data(),signature.size(),&empty,0,keys.first.data()),OQS_SUCCESS);
  auto emptySignature=CryptoPQ::dsa_sign(keys.second,nullptr,0);
  EXPECT_TRUE(CryptoPQ::dsa_verify(keys.first,nullptr,0,emptySignature));
#ifndef __SANITIZE_ADDRESS__
  // The legacy wrapper internally passes NULL for a zero-length context. It is
  // exercised only without sanitizers; production now uses the defined call.
  EXPECT_EQ(OQS_SIG_ml_dsa_65_verify(message,sizeof(message),signature.data(),signature.size(),keys.first.data()),OQS_SUCCESS);
  CryptoPQ::DsaSignature old;size_t size=old.size();
  ASSERT_EQ(OQS_SIG_ml_dsa_65_sign(old.data(),&size,message,sizeof(message),keys.second.data()),OQS_SUCCESS);
  EXPECT_TRUE(CryptoPQ::dsa_verify(keys.first,message,sizeof(message),old));
#endif
}
TEST(CompactCore,ReserveCommitAbortReopenUndo) {
  // Fresh test-only directory. Retain it for inspection; never delete another run.
  auto name=std::string("compact-reserve-")+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
  auto path=std::filesystem::temp_directory_path()/name;ASSERT_TRUE(std::filesystem::create_directory(path));
  Crypto::Hash a{{11}},b{{12}};Crypto::KeyImage spent{};spent.data[0]=5;
  LMDBBlockchainDB db;ASSERT_TRUE(db.open(path.string()));uint64_t reserve=999;ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,0);
  EXPECT_FALSE(db.putCompactReserve(a,0,99));
  db.beginWriteTxn();ASSERT_TRUE(db.putCompactReserve(a,0,99));ASSERT_TRUE(db.putSpentKey(spent,1));db.abortTxn();
  ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,0);EXPECT_FALSE(db.hasSpentKey(spent));
  db.beginWriteTxn();ASSERT_TRUE(db.putCompactReserve(a,0,99));ASSERT_TRUE(db.putSpentKey(spent,1));
  db.beginNestedWriteTxn();ASSERT_TRUE(db.putCompactReserve(b,99,98));db.abortNestedWriteTxn();
  ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,99);db.commitTxn();db.close();
  ASSERT_TRUE(db.open(path.string()));ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,99);EXPECT_TRUE(db.hasSpentKey(spent));
  db.beginWriteTxn();EXPECT_FALSE(db.putCompactReserve(a,99,98));ASSERT_TRUE(db.putCompactReserve(b,99,98));db.commitTxn();
  db.beginWriteTxn();EXPECT_FALSE(db.undoCompactReserve(a));ASSERT_TRUE(db.undoCompactReserve(b));db.abortTxn();
  ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,98);
  db.beginWriteTxn();ASSERT_TRUE(db.undoCompactReserve(b));ASSERT_TRUE(db.undoCompactReserve(a));ASSERT_TRUE(db.removeSpentKey(spent));db.commitTxn();
  ASSERT_TRUE(db.getCompactReserve(reserve));EXPECT_EQ(reserve,0);EXPECT_FALSE(db.hasSpentKey(spent));db.close();
}
} // namespace
#include "reserve_process_test.h"
int main(int argc,char** argv){
  reserveTestExecutable=std::filesystem::absolute(argv[0]).string();
  if(argc==4 && std::string(argv[1])=="--reserve-process-child") {
    try{return reserveProcessChild(argv[2],argv[3]);}
    catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 70;}
  }
  testing::InitGoogleTest(&argc,argv);return RUN_ALL_TESTS();
}

TEST(CompactRpcWorkBudget, ReservationsRefundsAndRecovery) {
  using namespace std::chrono;
  CryptoNote::CompactPqWorkBudget budget;
  const auto now = CryptoNote::CompactPqWorkBudget::Clock::now();
  constexpr uint64_t largest = CryptoNote::parameters::compactPqVerifyWeight(2, 32);
  constexpr uint64_t capacity = CryptoNote::parameters::COMPACT_PQ_PEER_WORK_BUDGET;
  ASSERT_TRUE(budget.reserve(largest, now));
  ASSERT_TRUE(budget.reserve(capacity - largest, now));
  EXPECT_FALSE(budget.reserve(1, now));
  budget.finish(largest, 0, now);
  EXPECT_TRUE(budget.reserve(largest, now));
  budget.finish(largest, largest, now);
  budget.finish(capacity - largest, capacity - largest, now);
  EXPECT_FALSE(budget.reserve(1, now));
  const auto refill = milliseconds(CryptoNote::parameters::DIFFICULTY_TARGET * 1000 /
      CryptoNote::parameters::PQ_COMPACT_BLOCK_VERIFY_BUDGET);
  EXPECT_FALSE(budget.reserve(1, now + refill - milliseconds(1)));
  EXPECT_TRUE(budget.reserve(1, now + refill));
  budget.finish(1, 0, now + refill);
  EXPECT_TRUE(budget.reserve(capacity, now + refill * capacity));
}
