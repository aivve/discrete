// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Discrete is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Discrete is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Discrete.  If not, see <http://www.gnu.org/licenses/>.

#include "PqCheckpointKey.h"

#include <cstring>
#include <vector>

#include "Common/Base58.h"
#include "CryptoNoteConfig.h"
#include "crypto_pq/PqBech32.h"
#include "crypto_pq/PqHash.h"

namespace CryptoNote {

namespace {

constexpr uint8_t kCheckpointKeyVersion = 0x01;

// Domain separation for the checkpoint signing digest. Deliberately distinct
// from kPqMessageDomain ("discrete-pq-message-v1") and from every consensus
// signing domain, so a checkpoint signature can never be replayed as a wallet
// message signature or a transaction signature, and vice versa.
constexpr char kCheckpointSignDomain[] = "discrete-pq-checkpoint-v1";

// checksum preimage = version || pub
std::string checkpointKeyChecksumPreimage(const CryptoPQ::Dsa44PublicKey& pub) {
  std::string m;
  m.push_back(static_cast<char>(kCheckpointKeyVersion));
  m.append(reinterpret_cast<const char*>(pub.data()), pub.size());
  return m;
}

std::array<uint8_t, 4> checkpointKeyChecksum(const CryptoPQ::Dsa44PublicKey& pub) {
  const std::string m = checkpointKeyChecksumPreimage(pub);
  CryptoPQ::Hash256 h = CryptoPQ::sha3_256(m.data(), m.size());
  std::array<uint8_t, 4> chk{};
  std::memcpy(chk.data(), h.data(), chk.size());
  return chk;
}

// The signed bytes: a domain-separated SHA3-256 digest of the payload.
CryptoPQ::Hash256 checkpointDigest(const std::string& payload) {
  std::vector<uint8_t> buf;
  buf.reserve((sizeof(kCheckpointSignDomain) - 1) + payload.size());
  buf.insert(buf.end(), kCheckpointSignDomain,
             kCheckpointSignDomain + (sizeof(kCheckpointSignDomain) - 1));
  buf.insert(buf.end(), payload.begin(), payload.end());
  return CryptoPQ::sha3_256(buf.data(), buf.size());
}

}  // namespace

std::string encodeCheckpointKey(const CryptoPQ::Dsa44PublicKey& pub) {
  std::string payload = checkpointKeyChecksumPreimage(pub);
  const std::array<uint8_t, 4> chk = checkpointKeyChecksum(pub);
  payload.append(reinterpret_cast<const char*>(chk.data()), chk.size());
  return encodeBech32m(kPqCheckpointKeyHrp, payload);
}

bool decodeCheckpointKey(const std::string& str, CryptoPQ::Dsa44PublicKey& out) {
  std::string payload;
  if (!decodeBech32m(str, kPqCheckpointKeyHrp, payload)) {
    return false;
  }
  if (payload.size() != 1 + out.size() + 4) {
    return false;
  }
  if (static_cast<uint8_t>(payload[0]) != kCheckpointKeyVersion) {
    return false;
  }
  std::memcpy(out.data(), payload.data() + 1, out.size());

  std::array<uint8_t, 4> got{};
  std::memcpy(got.data(), payload.data() + 1 + out.size(), got.size());
  return checkpointKeyChecksum(out) == got;
}

std::string checkpointSignedPayload(const std::string& genesisHex,
                                    const std::string& heightStr,
                                    const std::string& blockHashHex) {
  return genesisHex + ":" + heightStr + ":" + blockHashHex;
}

std::string signCheckpoint(const std::string& payload,
                           const CryptoPQ::Dsa44SecretKey& sk) {
  CryptoPQ::Hash256 digest = checkpointDigest(payload);
  CryptoPQ::Dsa44Signature sig = CryptoPQ::dsa44_sign(sk, digest.data(), digest.size());
  return Tools::Base58::encode_addr(
      CryptoNote::parameters::CRYPTONOTE_KEYS_SIGNATURE_BASE58_PREFIX,
      std::string(reinterpret_cast<const char*>(sig.data()), sig.size()));
}

bool verifyCheckpoint(const std::string& payload,
                      const CryptoPQ::Dsa44PublicKey& pub,
                      const std::string& signature) {
  std::string decoded;
  uint64_t prefix = 0;
  if (!Tools::Base58::decode_addr(signature, prefix, decoded) ||
      prefix != CryptoNote::parameters::CRYPTONOTE_KEYS_SIGNATURE_BASE58_PREFIX) {
    return false;
  }
  if (decoded.size() != CryptoPQ::kDsa44SignatureBytes) {
    return false;
  }
  CryptoPQ::Dsa44Signature sig;
  std::memcpy(sig.data(), decoded.data(), sig.size());
  CryptoPQ::Hash256 digest = checkpointDigest(payload);
  return CryptoPQ::dsa44_verify(pub, digest.data(), digest.size(), sig);
}

}  // namespace CryptoNote
