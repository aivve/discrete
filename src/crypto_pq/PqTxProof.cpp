// Copyright (c) 2026, The Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo.  If not, see <http://www.gnu.org/licenses/>.

#include "PqTxProof.h"

#include <cstring>

#include "Common/Base58.h"

namespace CryptoPQ {

namespace {

// info = domain (string contents, NO trailing NUL) || binder. Matches the PqDerive
// convention of hashing the literal domain bytes without the terminator.
Hash256 hkdfDomain(const uint8_t* ikm, std::size_t ikmLen,
                   const char* domain, const uint8_t* binder, std::size_t binderLen) {
  std::vector<uint8_t> info;
  const std::size_t dlen = std::strlen(domain);
  info.reserve(dlen + binderLen);
  info.insert(info.end(), domain, domain + dlen);
  if (binderLen != 0) info.insert(info.end(), binder, binder + binderLen);
  return hkdf_sha3_256(ikm, ikmLen, info.data(), info.size());
}

void le32(uint8_t out[4], uint32_t v) {
  out[0] = static_cast<uint8_t>(v & 0xFF);
  out[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
  out[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
  out[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

const char* kHexDigits = "0123456789abcdef";

int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

// --- §4 deterministic derivations ------------------------------------------

TxSecretKey deriveTxSecretKey(const SeedMaster& seedMaster,
                             const Hash256& inputsHash) noexcept {
  return hkdfDomain(seedMaster.data(), seedMaster.size(),
                    kDomainTxKeyRoot, inputsHash.data(), inputsHash.size());
}

KemMessage txOutputKemMessage(const TxSecretKey& r, uint32_t outputIndex) noexcept {
  uint8_t idx[4];
  le32(idx, outputIndex);
  return hkdfDomain(r.data(), r.size(), kDomainTxKeyKem, idx, sizeof(idx));
}

Rho txOutputRho(const TxSecretKey& r, uint32_t outputIndex) noexcept {
  uint8_t idx[4];
  le32(idx, outputIndex);
  return hkdfDomain(r.data(), r.size(), kDomainTxKeyRho, idx, sizeof(idx));
}

// --- §5.B tx secret key ----------------------------------------------------

AddressReceipt checkTxKey(const TxSecretKey& r,
                         const std::vector<ProofOutput>& outputs,
                         const KemPublicKey& addrViewPub,
                         const DsaPublicKey& addrSpendPub) {
  AddressReceipt res;
  for (const auto& out : outputs) {
    // Delivery check: the on-chain ciphertext must be exactly the one r encapsulates
    // to X's view key for this output index. kem_encaps_derand is deterministic.
    KemMessage m = txOutputKemMessage(r, out.outputIndex);
    std::pair<KemCiphertext, KemShared> enc = kem_encaps_derand(addrViewPub, m);
    if (enc.first != out.kemCt) continue;

    // Ownership check: the on-chain commitment must bind X's spend key + rho_j(r).
    Rho rho = txOutputRho(r, out.outputIndex);
    if (spendCommit(addrSpendPub, rho) != out.spendCommit) continue;

    res.total += out.amount;
    res.outputs.emplace_back(out.outputIndex, out.amount);
  }
  return res;
}

// --- §5.C payment proof ----------------------------------------------------

PaymentProof makePaymentProofFromTxKey(const TxSecretKey& r, uint32_t outputIndex) {
  PaymentProof p;
  p.outputIndex = outputIndex;
  p.rho = txOutputRho(r, outputIndex);
  return p;
}

PaymentProof makePaymentProofFromReceived(uint32_t outputIndex, const Rho& rho) {
  PaymentProof p;
  p.outputIndex = outputIndex;
  p.rho = rho;
  return p;
}

std::optional<uint64_t> checkPaymentProof(const PaymentProof& proof,
                                         const std::vector<ProofOutput>& outputs,
                                         const DsaPublicKey& addrSpendPub) {
  for (const auto& out : outputs) {
    if (out.outputIndex != proof.outputIndex) continue;
    if (spendCommit(addrSpendPub, proof.rho) == out.spendCommit) {
      return out.amount;
    }
    return std::nullopt;  // named output found, but it does not pay this address
  }
  return std::nullopt;    // proof names an output not present in the tx
}

// --- serialization ---------------------------------------------------------

std::string txSecretKeyToHex(const TxSecretKey& r) {
  std::string o;
  o.reserve(2 * r.size());
  for (uint8_t b : r) {
    o += kHexDigits[b >> 4];
    o += kHexDigits[b & 0x0F];
  }
  return o;
}

bool txSecretKeyFromHex(const std::string& hex, TxSecretKey& r) {
  if (hex.size() != 2 * r.size()) return false;
  for (std::size_t i = 0; i < r.size(); ++i) {
    int hi = hexNibble(hex[2 * i]);
    int lo = hexNibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    r[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

std::string encodePaymentProof(const PaymentProof& proof) {
  // blob = version(1) || LE32(outputIndex) || rho(32) = 37 bytes, then a tagged,
  // checksummed base58 (Tools::Base58::encode_addr appends a 4-byte checksum).
  std::string blob;
  blob.reserve(1 + 4 + 32);
  blob.push_back(static_cast<char>(kPaymentProofVersion));
  uint8_t idx[4];
  le32(idx, proof.outputIndex);
  blob.append(reinterpret_cast<const char*>(idx), 4);
  blob.append(reinterpret_cast<const char*>(proof.rho.data()), proof.rho.size());
  return Tools::Base58::encode_addr(kPaymentProofBase58Tag, blob);
}

bool decodePaymentProof(const std::string& encoded, PaymentProof& proof) {
  uint64_t tag = 0;
  std::string data;
  if (!Tools::Base58::decode_addr(encoded, tag, data)) return false;
  if (tag != kPaymentProofBase58Tag) return false;
  if (data.size() != 1 + 4 + 32) return false;
  if (static_cast<uint8_t>(data[0]) != kPaymentProofVersion) return false;

  uint32_t idx = 0;
  for (int i = 0; i < 4; ++i) {
    idx |= static_cast<uint32_t>(static_cast<uint8_t>(data[1 + i])) << (8 * i);
  }
  proof.outputIndex = idx;
  std::memcpy(proof.rho.data(), data.data() + 5, 32);
  return true;
}

}  // namespace CryptoPQ
