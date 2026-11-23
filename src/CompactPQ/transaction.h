#pragma once
#include "mixed_proof.h"
#include "CryptoNote.h"
#include "crypto_pq/PqDerive.h"
#include <string>

namespace CompactPQ {
using Commitment = std::array<uint8_t, XDS_CPQ_COMMIT_BYTES>;
enum class AmountKind : uint8_t { Public=0, Hidden=1 };
struct Output {
  AmountKind kind=AmountKind::Public;
  uint64_t amount=0; // MUST be zero for a hidden output.
  uint64_t unlockHeight=0;
  Commitment commitment{}; // MUST be zero for a public output.
  CryptoPQ::KemCiphertext kemCt{};
  CryptoPQ::Hash256 spendCommit{};
  std::vector<uint8_t> payload; // public: 56; hidden: 64 (rho, T, amount, tag).
};
struct Transaction {
  std::vector<CryptoNote::PqInput> inputs;
  std::vector<Output> outputs;
  uint64_t fee=0;
  std::vector<uint8_t> extra;
  std::vector<uint8_t> proof;
  std::vector<CryptoPQ::DsaSignature> signatures;
};
// A trusted chain resolver must produce these records from the exact outpoints.
// `spendable` includes unspent status, coinbase maturity and spend-height locks.
// The transaction never supplies its own input amounts or commitments.
struct ResolvedInput {
  CryptoPQ::InputRef ref{};
  bool exists=false, spendable=false;
  AmountKind kind=AmountKind::Public;
  uint64_t amount=0;
  Commitment commitment{};
  CryptoPQ::Hash256 spendCommit{};
};
struct CheckedTransfer {
  uint64_t fee=0, publicIn=0, publicOut=0;
  std::vector<CryptoPQ::Hash256> nullifiers;
};
// This fixed, bounded envelope is a module format. It is not a registered Core
// transaction subtype; Core's existing serializer and admission remain unchanged.
bool encode(const Transaction&, std::vector<uint8_t>& wire);
bool decode(const uint8_t* wire, size_t size, Transaction&);
bool makeStatement(const Transaction&, const std::vector<ResolvedInput>&,
  const CryptoPQ::Hash256& chainId, xds_cpq_statement&, std::string* error=nullptr);
bool signingDigest(const Transaction&, const CryptoPQ::Hash256& chainId,
  size_t inputIndex, CryptoPQ::Hash256& digest);
bool verifyTransfer(const Transaction&, const std::vector<ResolvedInput>&,
  const CryptoPQ::Hash256& chainId, uint64_t feeFloor, CheckedTransfer&,
  std::string* error=nullptr);
// Independent public reserve check after verifyTransfer. Apply this result and
// spent/output records in ONE chain database transaction; store the prior reserve
// in the same undo record for rollback. This helper itself mutates no chain state.
bool nextPoolReserve(uint64_t current,const CheckedTransfer&,uint64_t& next);
} // namespace CompactPQ
