#include "CompactPqPaymentProof.h"
#ifdef DISCRETE_COMPACT_PQ
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "crypto_pq/PqBech32.h"
#include "PqTxType.h"
#include "CryptoNoteConfig.h"
#include "Common/SecureMemory.h"
#include <algorithm>
#include <cstring>
#include <limits>

namespace CryptoNote { namespace {
constexpr size_t fixedBytes = 98; // version, chain, txid, authority, count
constexpr size_t maskBytes = XDS_CPQ_MASK_COEFFS * 3 / 8;
constexpr size_t entryBytes = 1 + 8 + 32 + maskBytes;
constexpr size_t maxEncodedBytes = 1300;
static_assert(XDS_CPQ_MASK_COEFFS % 8 == 0, "mask codec requires whole bytes");
const char* hrp(bool testnet) { return testnet ? "tdiscctp" : "discctp"; }
bool shape(const CompactPqPaymentProof& proof) {
  if (proof.entries.empty() || proof.entries.size() > 2) return false;
  for (size_t i = 0; i < proof.entries.size(); ++i) {
    const auto& e = proof.entries[i];
    if (e.outputIndex > 31 || !e.opening.amount ||
        (i && proof.entries[i - 1].outputIndex >= e.outputIndex)) return false;
    for (auto c : e.opening.mask) if (c < -2 || c > 2) return false;
  }
  return true;
}
}
std::string encodeCompactPqPaymentProof(const CompactPqPaymentProof& proof, bool testnet) {
  if (!shape(proof)) throw PqPaymentProofError("invalid confidential payment proof shape");
  std::string payload(fixedBytes + entryBytes * proof.entries.size(), '\0');
  Tools::SecretLock clear(&payload[0], payload.size());
  payload[0] = 1;
  std::memcpy(&payload[1], proof.genesisId.data(), 32);
  std::memcpy(&payload[33], proof.txid.data(), 32);
  std::memcpy(&payload[65], proof.spendAuthorityHash.data(), 32);
  payload[97] = static_cast<char>(proof.entries.size());
  size_t p = fixedBytes;
  for (const auto& e : proof.entries) {
    payload[p++] = static_cast<char>(e.outputIndex);
    for (size_t i = 0; i < 8; ++i) payload[p++] = static_cast<char>(e.opening.amount >> (8 * i));
    std::memcpy(&payload[p], e.opening.rho.data(), 32); p += 32;
    for (size_t i = 0; i < e.opening.mask.size(); ++i) {
      const unsigned value = static_cast<unsigned>(e.opening.mask[i] + 2);
      for (unsigned bit = 0; bit < 3; ++bit)
        payload[p + (3 * i + bit) / 8] |= static_cast<char>(((value >> bit) & 1) << ((3 * i + bit) % 8));
    }
    p += maskBytes;
  }
  return encodeBech32m(hrp(testnet), payload);
}
bool decodeCompactPqPaymentProof(const std::string& encoded, bool testnet, CompactPqPaymentProof& proof) {
  if (encoded.size() > maxEncodedBytes) return false;
  std::string payload;
  if (!decodeBech32m(encoded, hrp(testnet), payload)) return false;
  Tools::SecretLock clear(payload.empty() ? nullptr : &payload[0], payload.size());
  if (payload.size() < fixedBytes || payload[0] != 1) return false;
  const size_t count = static_cast<uint8_t>(payload[97]);
  if (!count || count > 2 || payload.size() != fixedBytes + count * entryBytes) return false;
  CompactPqPaymentProof parsed;
  std::memcpy(parsed.genesisId.data(), &payload[1], 32);
  std::memcpy(parsed.txid.data(), &payload[33], 32);
  std::memcpy(parsed.spendAuthorityHash.data(), &payload[65], 32);
  parsed.entries.resize(count);
  size_t p = fixedBytes;
  for (auto& e : parsed.entries) {
    e.outputIndex = static_cast<uint8_t>(payload[p++]);
    for (size_t i = 0; i < 8; ++i) e.opening.amount |= uint64_t(static_cast<uint8_t>(payload[p++])) << (8 * i);
    std::memcpy(e.opening.rho.data(), &payload[p], 32); p += 32;
    for (size_t i = 0; i < e.opening.mask.size(); ++i) {
      unsigned value = 0;
      for (unsigned bit = 0; bit < 3; ++bit)
        value |= ((static_cast<uint8_t>(payload[p + (3 * i + bit) / 8]) >> ((3 * i + bit) % 8)) & 1) << bit;
      if (value > 4) return false;
      e.opening.mask[i] = static_cast<int16_t>(value) - 2;
    }
    p += maskBytes;
  }
  if (!shape(parsed)) return false;
  proof = std::move(parsed);
  return true;
}
bool decodeCompactPqPaymentProof(const std::string& encoded, CompactPqPaymentProof& proof) {
  return decodeCompactPqPaymentProof(encoded, false, proof) || decodeCompactPqPaymentProof(encoded, true, proof);
}
uint64_t verifyCompactPqPaymentProof(const CompactPqPaymentProof& proof,
 const CryptoPQ::Hash256& genesis, const Transaction& tx, const ResolvedRecipient& recipient) {
  if (!shape(proof) || proof.genesisId != genesis ||
      proof.spendAuthorityHash != pqSpendAuthorityHash(recipient.spendPub) ||
      tx.version != TRANSACTION_VERSION_1 || tx.txType != TX_COMPACT_PQ ||
      tx.outputs.empty() || tx.outputs.size() > 32)
    throw PqPaymentProofError("confidential payment proof context mismatch");
  const auto txid = getObjectHash(tx);
  if (std::memcmp(txid.data, proof.txid.data(), 32))
    throw PqPaymentProofError("confidential payment proof transaction mismatch");
  uint64_t total = 0;
  for (const auto& e : proof.entries) {
    if (e.outputIndex >= tx.outputs.size()) throw PqPaymentProofError("payment proof output index");
    const auto& out = tx.outputs[e.outputIndex];
    const auto authority = CryptoPQ::spendCommit(recipient.spendPub, e.opening.rho);
    if (const auto* hidden = boost::get<PqCompactOutput>(&out.target)) {
      std::array<uint8_t, XDS_CPQ_COMMIT_BYTES> commitment{};
      if (out.amount || std::memcmp(hidden->spendCommit.data, authority.data(), 32) ||
          xds_cpq_commit(e.opening.amount, e.opening.mask.data(), e.opening.mask.size(),
            commitment.data(), commitment.size()) != XDS_CPQ_OK || commitment != hidden->amountCommitment)
        throw PqPaymentProofError("confidential payment opening mismatch");
    } else if (const auto* visible = boost::get<PqOutput>(&out.target)) {
      if (out.amount != e.opening.amount || std::memcmp(visible->spendCommit.data, authority.data(), 32) ||
          std::any_of(e.opening.mask.begin(), e.opening.mask.end(), [](int16_t c) { return c != 0; }))
        throw PqPaymentProofError("public withdrawal opening mismatch");
    } else throw PqPaymentProofError("unsupported payment proof output");
    if (e.opening.amount > std::numeric_limits<uint64_t>::max() - total)
      throw PqPaymentProofError("payment proof total overflow");
    total += e.opening.amount;
  }
  return total;
}
}
#endif
