#pragma once
#include "CompactPqTransactionBuilder.h"
#include "PqSender.h"
#include "CompactPqPaymentProof.h"
#include "SentPaymentsStore.h"
#ifdef DISCRETE_COMPACT_PQ
namespace CryptoNote {
struct CompactPqSendResult {
  Transaction tx;
  uint64_t fee=0,sent=0,change=0;
  std::vector<CompactPqSpendInput> selected;
  std::vector<CompactPqPaymentProof> proofs; // one per recipient, excludes change
  // Output index of the hidden change note, chosen uniformly among the output
  // positions so change is not identifiable by place; SIZE_MAX when there is none.
  size_t changeIndex=SIZE_MAX;
};
// No denomination splitting: one output per recipient, plus optional hidden
// change. The caller selects public recipients only for an explicit withdrawal.
CompactPqSendResult buildCompactPqSend(const std::vector<CompactPqSpendInput>&,
  const PqWalletKeys&,const PqSendRequest&,bool publicRecipients=false);
SentPaymentRecord makeCompactPqSentRecord(const CompactPqSendResult&,
  const std::vector<PqSendOutput>&,const CryptoPQ::Hash256& genesis,bool testnet,
  const std::vector<std::string>& recipientAddresses = {});
}
#endif
