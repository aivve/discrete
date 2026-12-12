#pragma once
#include "transaction.h"
#include <optional>

namespace CompactPQ {
struct Opening {
  uint64_t amount=0, subaddress=0;
  CryptoPQ::Rho rho{};
  std::array<int16_t,XDS_CPQ_MASK_COEFFS> mask{};
  ~Opening();
};
// The primary key is tested first. A successful deposit match identifies the
// corresponding entry in the wallet's issued-key list.
struct DepositScan {
  const std::vector<CryptoPQ::DsaPublicKey>& keys;
  std::optional<size_t> matchedIndex;
};
// Normal sender path: fresh ML-KEM encapsulation and random rho, then a shared-
// secret receiver self-check. Spend authorization remains the long-term key.
Output makeHiddenOutput(const CryptoPQ::KemPublicKey&, const CryptoPQ::DsaPublicKey&,
  const CryptoPQ::Hash256& chainId,const std::vector<CryptoPQ::InputRef>& inputs,
  uint32_t outputIndex,uint64_t unlockHeight,uint64_t amount,uint64_t subaddress,
  Opening& senderOpening);
// One decapsulation/decryption, independent of T and amount. Reconstructs the
// exact commitment before publishing a recovered opening. False leaves it intact.
bool scanHiddenOutput(const Output&,const CryptoPQ::KemSecretKey&,
  const CryptoPQ::DsaPublicKey&,const CryptoPQ::Hash256& chainId,
  const std::vector<CryptoPQ::InputRef>& inputs,uint32_t outputIndex,Opening&);
bool scanHiddenOutput(const Output&,const CryptoPQ::KemSecretKey&,
  const CryptoPQ::DsaPublicKey&,const CryptoPQ::Hash256& chainId,
  const std::vector<CryptoPQ::InputRef>& inputs,uint32_t outputIndex,Opening&,DepositScan* deposits);
} // namespace CompactPQ
