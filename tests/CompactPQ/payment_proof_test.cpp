#include "Wallet/CompactPqSender.h"
#include "Wallet/PaymentProofArchive.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "crypto_pq/PqBech32.h"
#include <gtest/gtest.h>
#include <iostream>
using namespace CryptoNote;
namespace {
const auto owner=derivePqWalletKeys(CryptoPQ::SeedMaster{{140}});
const auto payee=derivePqWalletKeys(CryptoPQ::SeedMaster{{141}});
const CryptoPQ::Hash256 genesis{{71}};
const ResolvedRecipient recipient{payee.viewPub,payee.spendPub,44};
CompactPqSendResult send(bool visible=false,bool twoRecipients=false,bool exact=false) {
  CompactPqSpendInput in;
  in.source.exists=in.source.spendable=true;in.source.prevTxid.data[0]=85;
  in.source.output.amount=800000;in.opening.amount=800000;in.opening.rho[0]=42;
  CoinbaseOutput output;auto sc=CryptoPQ::spendCommit(owner.spendPub,in.opening.rho);
  std::copy(sc.begin(),sc.end(),output.spendCommit.data);in.source.output.target=output;
  PqSendRequest request;request.genesisId=genesis;request.explicitFee=200000;
  request.recipients={{payee.viewPub,payee.spendPub,300000,44}};
  if(exact)request.recipients[0].amount=600000;
  if(twoRecipients)request.recipients.push_back({payee.viewPub,payee.spendPub,300000,44});
  return buildCompactPqSend({in},owner,request,visible);
}
TEST(CompactPaymentProof,HiddenRoundTripDisclosureAndBindings) {
  const auto result=send();ASSERT_EQ(result.proofs.size(),1u);
  const auto& proof=result.proofs[0];ASSERT_EQ(proof.entries.size(),1u);
  EXPECT_EQ(proof.entries[0].outputIndex,0u);EXPECT_EQ(result.change,300000u);
  const auto bytes=toBinaryArray(result.tx);
  const auto encoded=encodeCompactPqPaymentProof(proof,true);
  std::cout<<"Confidential receipt characters: "<<encoded.size()<<"; chain bytes: "<<bytes.size()<<"\n";
  CompactPqPaymentProof decoded;ASSERT_TRUE(decodeCompactPqPaymentProof(encoded,true,decoded));
  EXPECT_EQ(encodeCompactPqPaymentProof(decoded,true),encoded);
  EXPECT_EQ(verifyCompactPqPaymentProof(decoded,genesis,result.tx,recipient),300000u);
  EXPECT_EQ(toBinaryArray(result.tx),bytes);
  EXPECT_FALSE(decodeCompactPqPaymentProof(encoded,false,decoded));
  auto wrongNetwork=genesis;wrongNetwork[0]^=1;
  EXPECT_THROW(verifyCompactPqPaymentProof(proof,wrongNetwork,result.tx,recipient),PqPaymentProofError);
  auto changed=proof;changed.entries[0].opening.amount++;
  EXPECT_THROW(verifyCompactPqPaymentProof(changed,genesis,result.tx,recipient),PqPaymentProofError);
  changed=proof;changed.entries[0].opening.mask[0]=changed.entries[0].opening.mask[0]==2?1:2;
  EXPECT_THROW(verifyCompactPqPaymentProof(changed,genesis,result.tx,recipient),PqPaymentProofError);
  changed=proof;changed.entries[0].opening.rho[0]^=1;
  EXPECT_THROW(verifyCompactPqPaymentProof(changed,genesis,result.tx,recipient),PqPaymentProofError);
  changed=proof;changed.entries[0].outputIndex=1;
  EXPECT_THROW(verifyCompactPqPaymentProof(changed,genesis,result.tx,recipient),PqPaymentProofError);
  auto wrongRecipient=recipient;wrongRecipient.spendPub=owner.spendPub;
  EXPECT_THROW(verifyCompactPqPaymentProof(proof,genesis,result.tx,wrongRecipient),PqPaymentProofError);
  auto wrongTx=result.tx;wrongTx.extra.push_back(1);
  EXPECT_THROW(verifyCompactPqPaymentProof(proof,genesis,wrongTx,recipient),PqPaymentProofError);
  // A payment receipt establishes spend authority, not a private routing index.
  auto anotherRoute=recipient;anotherRoute.subaddrIndexT=UINT64_MAX;anotherRoute.viewPub=owner.viewPub;
  EXPECT_EQ(verifyCompactPqPaymentProof(proof,genesis,result.tx,anotherRoute),300000u);
}
TEST(CompactPaymentProof,ExactBalancePaymentKeepsTwoHiddenOutputSlots) {
  const auto result=send(false,false,true);
  EXPECT_EQ(result.change,0u);ASSERT_EQ(result.tx.outputs.size(),2u);
  const auto* payment=boost::get<PqCompactOutput>(&result.tx.outputs[0].target);
  const auto* change=boost::get<PqCompactOutput>(&result.tx.outputs[1].target);
  ASSERT_NE(payment,nullptr);ASSERT_NE(change,nullptr);
  EXPECT_EQ(payment->kemCt.size(),change->kemCt.size());EXPECT_EQ(payment->encPayload.size(),change->encPayload.size());
  Crypto::Hash chain;std::copy(genesis.begin(),genesis.end(),chain.data);
  CompactPQ::Opening opening;
  ASSERT_TRUE(scanCompactPqOutput(result.tx,1,owner.viewSk,owner.spendPub,chain,opening));EXPECT_EQ(opening.amount,0u);
  ASSERT_EQ(result.proofs.size(),1u);ASSERT_EQ(result.proofs[0].entries.size(),1u);
  EXPECT_EQ(result.proofs[0].entries[0].outputIndex,0u);
  EXPECT_EQ(verifyCompactPqPaymentProof(result.proofs[0],genesis,result.tx,recipient),600000u);
}
TEST(CompactPaymentProof,CanonicalBoundedDecodeAndTwoOutputs) {
  const auto result=send(false,true);auto proof=result.proofs[0];
  proof.entries.push_back(result.proofs[1].entries[0]);
  const auto encoded=encodeCompactPqPaymentProof(proof,false);
  CompactPqPaymentProof decoded;ASSERT_TRUE(decodeCompactPqPaymentProof(encoded,false,decoded));
  EXPECT_EQ(verifyCompactPqPaymentProof(decoded,genesis,result.tx,recipient),600000u);
  const auto original=encodeCompactPqPaymentProof(decoded,false);
  for(size_t n=0;n<encoded.size();++n){
    ASSERT_FALSE(decodeCompactPqPaymentProof(encoded.substr(0,n),false,decoded))<<n;
    ASSERT_EQ(encodeCompactPqPaymentProof(decoded,false),original)<<n;
  }
  EXPECT_FALSE(decodeCompactPqPaymentProof(std::string(1301,'q'),false,decoded));
  std::string payload;ASSERT_TRUE(decodeBech32m(encoded,"discctp",payload));
  auto altered=payload;altered[0]=2;
  EXPECT_FALSE(decodeCompactPqPaymentProof(encodeBech32m("discctp",altered),false,decoded));
  altered=payload;altered[97]=3;
  EXPECT_FALSE(decodeCompactPqPaymentProof(encodeBech32m("discctp",altered),false,decoded));
  altered=payload;altered[98+329]=0; // repeated index
  EXPECT_FALSE(decodeCompactPqPaymentProof(encodeBech32m("discctp",altered),false,decoded));
  altered=payload;altered[98+1+8+32]|=7; // unused 3-bit mask code
  EXPECT_FALSE(decodeCompactPqPaymentProof(encodeBech32m("discctp",altered),false,decoded));
  EXPECT_FALSE(decodeCompactPqPaymentProof(encodeBech32m("discctp",payload+std::string(1,'\0')),false,decoded));
  auto duplicate=proof;duplicate.entries[1].outputIndex=0;
  EXPECT_THROW(encodeCompactPqPaymentProof(duplicate,false),PqPaymentProofError);
}
TEST(CompactPaymentProof,PublicWithdrawalAndArchive) {
  const auto result=send(true);const auto& proof=result.proofs[0];
  EXPECT_EQ(verifyCompactPqPaymentProof(proof,genesis,result.tx,recipient),300000u);
  auto changed=proof;changed.entries[0].opening.mask[0]=1;
  EXPECT_THROW(verifyCompactPqPaymentProof(changed,genesis,result.tx,recipient),PqPaymentProofError);
  const auto record=makeCompactPqSentRecord(result,{{payee.viewPub,payee.spendPub,300000,44}},genesis,true);
  Crypto::Hash chain;std::copy(genesis.begin(),genesis.end(),chain.data);
  const auto txid=getObjectHash(result.tx);
  const auto archive=PaymentProofArchive::encodeRecord(chain,txid,record);
  Crypto::Hash parsedChain{},parsedId{};SentPaymentRecord parsed;
  ASSERT_TRUE(PaymentProofArchive::decodeRecord(archive,parsedChain,parsedId,parsed));
  ASSERT_EQ(parsed.recipients.size(),1u);EXPECT_EQ(parsed.recipients[0].proof,record.recipients[0].proof);
  EXPECT_EQ(parsedChain,chain);EXPECT_EQ(parsedId,txid);
  auto mismatched=chain;mismatched.data[0]^=1;
  EXPECT_FALSE(PaymentProofArchive::decodeRecord(PaymentProofArchive::encodeRecord(mismatched,txid,record),parsedChain,parsedId,parsed));
}
}
int main(int argc,char** argv){testing::InitGoogleTest(&argc,argv);return RUN_ALL_TESTS();}
