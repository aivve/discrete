#pragma once
#ifdef DISCRETE_COMPACT_PQ
#include "CompactPQ/delivery.h"
#include "CryptoNote.h"
#include "crypto_pq/PqPaymentProof.h"

namespace CryptoNote {
struct CompactPqPaymentProofEntry {
  uint32_t outputIndex = 0;
  CompactPQ::Opening opening;
};
struct CompactPqPaymentProof {
  CryptoPQ::Hash256 genesisId{}, txid{}, spendAuthorityHash{};
  std::vector<CompactPqPaymentProofEntry> entries;
};
// Off-chain, voluntary disclosure of selected amounts and their spend authority.
// Contains no view/spend secret, KEM shared secret, or change opening. Like v2,
// this does not establish recipient delivery or the SingleKeyIndex route T.
std::string encodeCompactPqPaymentProof(const CompactPqPaymentProof&, bool testnet);
// Bounded, canonical parser. Failure leaves the destination unchanged.
bool decodeCompactPqPaymentProof(const std::string&, bool testnet, CompactPqPaymentProof&);
bool decodeCompactPqPaymentProof(const std::string&, CompactPqPaymentProof&);
// The caller must obtain the transaction from the intended chain. The verifier
// hashes its full contents; a receipt is not a chain inclusion/confirmation proof.
uint64_t verifyCompactPqPaymentProof(const CompactPqPaymentProof&,
  const CryptoPQ::Hash256& genesis, const Transaction&, const ResolvedRecipient&);
}
#endif
