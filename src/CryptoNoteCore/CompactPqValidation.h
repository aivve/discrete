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
bool checkCompactPqSemantic(const Transaction&,std::string* error=nullptr);
bool checkCompactPqInputs(const Transaction&,const std::vector<CompactPqResolvedInput>&,
  const Crypto::Hash& chainId,uint64_t feeFloor,CompactPqDelta&,std::string* error=nullptr);
bool compactPqNextReserve(uint64_t,const CompactPqDelta&,uint64_t&);
bool compactPqSigningDigest(const Transaction&,const Crypto::Hash& chainId,size_t inputIndex,
  CryptoPQ::Hash256& digest);
#ifdef DISCRETE_COMPACT_PQ
bool makeCompactPqProof(Transaction&,const std::vector<CompactPqResolvedInput>&,
  const Crypto::Hash& chainId,const xds_cpq_witness&,const uint8_t coins[32],std::string* error=nullptr);
#endif
} // namespace CryptoNote
