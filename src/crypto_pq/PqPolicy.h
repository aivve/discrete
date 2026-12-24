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

// Policy outputs (DISCRETE-AUTH-SPEC-001 v0.6, section 6) as far as the rescue
// fork needs them: the 70-byte policy encoding, its hashes, the policy spend
// commitment, nullifier v2 and the wallet's SINGLE key on suite 0x0101.
//
// Only the SINGLE template (0x04) on SLH-DSA-SHAKE-192s is accepted by
// consensus. Every other version, template or suite value parses as "unknown"
// and is rejected at spend time (spec 6.1); RECOVERABLE, VAULT and GUARDED are
// later work.
//
// FROZEN with the rescue fork (spec 12.2): the encoding, every hash below and
// the SINGLE key derivation. tests/test_pq_policy.cpp pins them against
// vectors computed independently (tests/vectors/pq_policy_single.py).

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "PqHash.h"
#include "PqDerive.h"
#include "PqSeed.h"
#include "PqRescue.h"
#include "PqSlhDsa.h"

namespace CryptoPQ {

constexpr std::size_t kPolicyBytes = 70;
using Policy = std::array<uint8_t, kPolicyBytes>;

constexpr uint8_t kPolicyVersion1 = 0x01;

enum class PolicyTemplate : uint8_t {
  Recoverable = 0x01,
  Vault       = 0x02,
  // 0x03 reserved (inheritance)
  Single      = 0x04,
  Guarded     = 0x05,
};

// Parsed fields of a policy (spec 6.1 table).
struct PolicyFields {
  uint8_t  version = kPolicyVersion1;
  uint8_t  tmpl = 0;
  uint16_t primarySuite = 0;
  Hash256  primaryKeyHash{};
  uint16_t recoverySuite = 0;
  Hash256  recoveryKeyHash{};
};

Policy encodePolicy(const PolicyFields& fields) noexcept;
PolicyFields decodePolicy(const Policy& policy) noexcept;

// The policy a SINGLE rescue destination commits to: version 1, template 0x04,
// primarySuite 0x0101, primaryKeyHash = policyKeyHash(pk), no recovery key.
Policy singlePolicy(const SlhPublicKey& pk) noexcept;

// True only for a policy consensus can spend today: exactly singlePolicy(pk) for
// some pk, i.e. version 1, template SINGLE, primary suite 0x0101, recovery
// suite 0 and a zero recovery key hash. Anything else is unknown (spec 6.1).
bool isSupportedSinglePolicy(const Policy& policy) noexcept;

// primaryKeyHash = SHA3-256("discrete-pq-policy-key-v1" || primaryPub)
Hash256 policyKeyHash(const uint8_t* primaryPub, std::size_t len) noexcept;
// policyHash = SHA3-256("discrete-pq-policy-v1" || policy)
Hash256 policyHash(const Policy& policy) noexcept;
// spendCommit of a policy output: policySpendCommit(policyHash, rho), declared in
// PqRescue.h (shared with RescueOutputs).
// nullifier_v2 = SHA3-256("discrete-pq-nullifier-v2" || policyHash || rho ||
//                         prevTxid || LE32(prevOutIndex))
Hash256 nullifierV2(const Hash256& policyHash, const Rho& rho,
                    const std::array<uint8_t, 32>& prevTxid, uint32_t prevOutIndex) noexcept;

// --- Transcript v3 (spec 7.2) ------------------------------------------------
//
// Used by every transfer that has at least one POLICY input; transfers with
// legacy inputs only keep transcript v2, so their bytes and signatures do not
// change. One digest per key-carrying input (`signer`):
//
//   SHA3-256( "discrete-pq-tx-sign-v3" || chainId(32)
//           || version(1) || txType(1) || LE64(unlockHeight)
//           || LE32(nInputs) || for each input:
//                prevTxid(32) || LE32(prevOutIndex) || form(1) || path(1)
//                || keyHash(32) || policyHash(32) || rho(32) || LE32(keyRef)
//           || LE32(nOutputs) || for each output:
//                type(1) || LE64(amount) || LE64(unlockHeight) || kemCt(1088)
//                || encPayload(56) || spendCommit(32)
//           || LE32(extraLen) || extra || LE64(fee)
//           || LE32(signer) )
//
// keyHash = policyKeyHash(revealed key): the 1952-byte ML-DSA key of a LEGACY
// input, the 48-byte SLH-DSA primary key of a POLICY input. policyHash is
// policyHash(policy) for a POLICY input and 32 zero bytes for a LEGACY one.
// Signatures and proofs are excluded. A key-reference input lists the key
// and policy of the input it references, exactly as v2 lists its key.
std::vector<Hash256> txSigningDigestsV3(const UnsignedTx& tx, const Hash256& chainId,
                                        const std::vector<uint32_t>& signers);

// --- The wallet's SINGLE key (spec 6.4) -------------------------------------
//
//   recovery_seed = HKDF-SHA3-256(seed_master, salt = 32 zero bytes,
//                                 info = "discrete-pq-recovery-root-v1", L = 32)
//   SK.seed || SK.prf || PK.seed = SHAKE256(recovery_seed, 72)
//   (pk, sk) = SLH-DSA-SHAKE-192s.KeyGen_internal(SK.seed, SK.prf, PK.seed)
//
// The mnemonic the wallet already has yields the key; no new backup.
Hash256 deriveRecoverySeed(const SeedMaster& seedMaster) noexcept;

struct SingleKeys {
  SlhPublicKey pk{};
  SlhSecretKey sk{};
  Policy policy{};
  Hash256 policyHash{};
  ~SingleKeys();
};

// Full derivation: keys, the SINGLE policy and its hash.
SingleKeys deriveSingleKeys(const SeedMaster& seedMaster);

// deriveSingleKeys(seedMaster).policyHash, cached per process (public value only).
Hash256 singlePolicyHash(const SeedMaster& seedMaster);

}  // namespace CryptoPQ
