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

#pragma once

#include <string>

#include "crypto_pq/PqDsa44.h"

// DNS checkpoint signing key — the maintainer identity that authorizes the
// signed checkpoint TXT records served from DNS_CHECKPOINTS_HOST.
//
// This is a SIGNING-ONLY identity: a bare ML-DSA-44 public key with no ML-KEM
// half. A checkpoint signer never receives or spends anything, so it needs no
// view key and none of the address machinery — unlike a PqAddress, which
// bundles viewPub (to receive) + spendPub (to spend).
//
// Why ML-DSA-44 rather than the wallet's ML-DSA-65 spend key: a -65 signature
// is 3309 bytes and cannot fit a single DNS TXT record under the 4096
// wire-format-byte limit in ANY printable encoding (base64 of 3309 B is already
// 4412 B). See PqDsa44.h for the full size argument.
//
// String form (bech32m, HRP "dcpk"), mirroring PqAddress's layout:
//   version (1) || pub (1312) || checksum (4)
//   checksum = first 4 bytes of SHA3-256(version || pub)
// The checksum plus the bech32m checksum make a mistyped key baked into
// DNS_CHECKPOINT_SIGNERS fail loudly at startup instead of silently rejecting
// every record.
//
// The key is NOT network-tagged: cross-network replay is already prevented by
// binding the signed payload to this chain's genesis hash (see
// checkpointSignedPayload), so one maintainer key can serve mainnet and testnet.

namespace CryptoNote {

constexpr char kPqCheckpointKeyHrp[] = "dcpk";

// Encode an ML-DSA-44 checkpoint public key to its "dcpk1…" string form.
std::string encodeCheckpointKey(const CryptoPQ::Dsa44PublicKey& pub);

// Decode and verify a "dcpk1…" string. Returns false on a bad HRP, bad bech32m
// checksum, wrong length, unknown version, or payload-checksum mismatch.
bool decodeCheckpointKey(const std::string& str, CryptoPQ::Dsa44PublicKey& out);

// The exact bytes a checkpoint signature covers, bound to this chain's genesis
// so a signature is worthless on any other chain that trusts the same key:
//   "<genesis_hex>:<height>:<block_hash_hex>"
// Both hex fields are lowercase, as produced by Common::podToHex.
std::string checkpointSignedPayload(const std::string& genesisHex,
                                    const std::string& heightStr,
                                    const std::string& blockHashHex);

// Sign a checkpoint payload. Returns the base58 signature string (tagged with
// CRYPTONOTE_KEYS_SIGNATURE_BASE58_PREFIX) that goes in the DNS record's third
// field. ~3335 characters for a 2420-byte ML-DSA-44 signature.
std::string signCheckpoint(const std::string& payload,
                           const CryptoPQ::Dsa44SecretKey& sk);

// Verify a checkpoint signature produced by signCheckpoint. Returns false on
// any failure (malformed base58, wrong tag, wrong length, bad signature).
bool verifyCheckpoint(const std::string& payload,
                      const CryptoPQ::Dsa44PublicKey& pub,
                      const std::string& signature);

}  // namespace CryptoNote
