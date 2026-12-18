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

// xi-proof: a zero-knowledge proof of knowledge of the keygen seed xi behind a
// legacy ML-DSA-65 spend key, used as the witness of the RECOVERY path
// (docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md, section 8, suite 0x0102).
//
// Statement: rho_key = spend_pub[0..32] = SHAKE256(xi || 0x06 || 0x05)[0..32].
// A lattice break gives an attacker the ML-DSA secret but not xi (a SHAKE
// preimage), so only the owner can produce a proof. The proof is bound to the
// bound context below, so it authorizes exactly one key group of one
// transaction on one network.
//
// The proof system is a pluggable backend. The backend is external/xi_faest:
// VOLE-in-the-head on the vendored faest-ref (FAEST v3, EM-192f, MIT), built by
// default when meson and ninja are found (DISCRETE_XI_PROOF_FAEST,
// DISCRETE_XI_FAEST_FIELDS). Without a backend, or on a CPU that cannot run the
// field code it was built with, xiProofBackendAvailable() is false, every
// verification fails and proving throws: a node built that way rejects recovery
// transactions, which is only acceptable while RECOVERY_ONLY is unscheduled. The
// daemon refuses to start with RECOVERY_ONLY scheduled unless the backend is
// available and xiProofSelfTest() passes.

#include <cstddef>
#include <cstdint>
#include <vector>

#include "PqDsa.h"
#include "PqHash.h"

namespace CryptoPQ {

constexpr uint16_t kXiProofSuiteId = 0x0102;
constexpr char kXiProofDomain[] = "discrete-pq-xi-proof-v1";
constexpr std::size_t kXiProofDomainBytes = sizeof(kXiProofDomain) - 1;  // 23
// domain || LE16(suite) || chainId || SHA3-256(spend_pub) || LE32(keyRef) || digest
constexpr std::size_t kXiProofContextBytes = kXiProofDomainBytes + 2 + 32 + 32 + 4 + 32;

// True when this binary carries a xi-proof backend.
bool xiProofBackendAvailable() noexcept;
// Proof length of the built backend (0 without one). Exact: other lengths reject.
std::size_t xiProofSize() noexcept;
// Full xi-proof verifications run on this thread (cache hits not counted). The
// P2P layer charges peers for verifications that land nothing in the pool.
uint64_t xiProofVerificationCount() noexcept;
// Prove and verify a throwaway proof, and check it rejects another context and a
// flipped bit. The daemon runs it at startup when the recovery path is scheduled.
bool xiProofSelfTest() noexcept;
// Human-readable backend name and parameter set, or "none".
const char* xiProofBackendName() noexcept;

// The spec 8.2 bound context for one key group: keyRef is the index of the
// group's key-carrying input, digest its transcript-v2 signing digest.
std::vector<uint8_t> xiProofContext(const Hash256& chainId, const DsaPublicKey& spendPub,
                                    uint32_t keyRef, const Hash256& digest);

// True when xi is the keygen seed of spendPub's rho_key prefix.
bool xiMatchesKey(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept;

// Verify a proof for spendPub's rho_key under `context`. False on any failure,
// including a missing backend.
bool xiProofVerify(const DsaPublicKey& spendPub, const std::vector<uint8_t>& context,
                   const uint8_t* proof, std::size_t proofLen) noexcept;

// Prove knowledge of xi for spendPub under `context`. Throws std::runtime_error
// when there is no backend or xi does not match the key.
std::vector<uint8_t> xiProofProve(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub,
                                  const std::vector<uint8_t>& context);

}  // namespace CryptoPQ
