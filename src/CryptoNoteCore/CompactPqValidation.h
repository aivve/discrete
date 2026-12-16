#pragma once
#include "CryptoNote.h"
#include "crypto_pq/PqHash.h"
#include <string>
#ifdef DISCRETE_COMPACT_PQ
#include "CompactPQ/mixed_proof.h"
#endif

namespace CryptoNote {
struct CompactPqResolvedInput {
  Crypto::Hash prevTxid{};
  uint32_t prevOutIndex=0;
  TransactionOutput output{};
  bool exists=false, spendable=false;
};
struct CompactPqDelta {
  uint64_t publicIn=0, publicOut=0, fee=0;
  std::vector<Crypto::Hash> nullifiers;
};
bool compactPqSupported();
// Whether this node can validate compact proofs at all: the backend is built
// in and its runtime requirements hold (thread-safe MPFR). A node on a network
// with a compact activation height must not run without it: it would reject
// every compact block and fork off.
bool compactPqNodeReady(std::string* why=nullptr);
// Proof-verification weight (CryptoNoteConfig.h compactPqVerifyWeight units)
// this thread has actually spent, cache hits excluded. A meter for per-peer
// wasted-work accounting, like freeRegPowEvaluationCount().
uint64_t compactPqVerificationWork();
// Consensus verification weight of one transaction (0 unless TX_COMPACT_PQ),
// and of a block's attached transaction blobs: the cheap pre-pass that runs
// before any of them is verified. A blob that does not parse weighs 0 here and
// fails on its own later.
uint64_t compactPqVerifyWeightOf(const Transaction&);
uint64_t compactPqBlobsVerifyWeight(const std::vector<BinaryArray>& transactionBlobs);
bool checkCompactPqSemantic(const Transaction&,std::string* error=nullptr);
bool checkCompactPqInputs(const Transaction&,const std::vector<CompactPqResolvedInput>&,
  const Crypto::Hash& chainId,uint64_t feeFloor,CompactPqDelta&,std::string* error=nullptr,
  bool* proofRejected=nullptr);
bool compactPqNextReserve(uint64_t,const CompactPqDelta&,uint64_t&);
// Ceiling on the hidden reserve after a compact transaction, gated on the
// compact activation height itself: while compact amounts are not active the
// ceiling is the full eventual emission (moneySupply); once they are active
// it is the coins actually issued through the parent block
// (alreadyGeneratedCoins). Decided 2026-12-15: the tightened rule shares the
// hidden amounts' own hardfork, so it wakes up exactly when they do.
uint64_t compactPqReserveCeiling(bool active,uint64_t moneySupply,uint64_t alreadyGeneratedCoins);
bool compactPqSigningDigest(const Transaction&,const Crypto::Hash& chainId,size_t inputIndex,
  CryptoPQ::Hash256& digest);
#ifdef DISCRETE_COMPACT_PQ
bool makeCompactPqProof(Transaction&,const std::vector<CompactPqResolvedInput>&,
  const Crypto::Hash& chainId,const xds_cpq_witness&,const uint8_t coins[32],std::string* error=nullptr);
#endif
} // namespace CryptoNote
