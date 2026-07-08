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

// Phase 3 (untraceability) serial scheme — the pure serial helpers.
//
// Resolved design (docs/PQ-PHASE3-UNTRACEABILITY.md): a shielded coin's pool
// leaf IS a commitment to its serial secret,
//
//   leaf = Com(serialSecretToPoly(s); r)
//
// and a spend REVEALS s, then proves (one-out-of-many over the pool window)
// that some leaf minus publicPolyCommitment(poly(s)) opens to zero. The serial
// is the opened message itself, so "the revealed serial derives from the
// proven coin" is structural — there is no separate serial-image equation to
// bind (the forgeable-nullifier class of bug, BTX audit C-002, cannot be
// expressed): a leaf opening to two different serials is a commitment-binding
// break. Uniqueness per coin is exact, not up-to-proof-slack.
//
// s itself is derived per coin from the KEM shared secret in PqShield.h (the
// self-shield model — see the doc for why the creator of a leaf knows every
// secret in it, and why that is safe only when creator == owner). The revealed
// 32-byte s maps into the spent-marker set under the ALREADY-RESERVED
// kReservedShieldedSerial domain ("discrete-pq-serial-v1", PqDerive.h): one
// unified spent_keys table, separated from Phase-1 nullifiers by derivation
// domain alone.
//
// *** GROUNDWORK — NOT CONSENSUS. ***

#include <array>
#include <cstdint>
#include <vector>

#include "../PqHash.h"
#include "LatticeCommit.h"

namespace CryptoPQ {
namespace Lattice {

using SerialSecret = std::array<uint8_t, 32>;

// Spent-marker tag: SHA3-256("discrete-pq-serial-v1" ‖ s) — what consensus
// stores in the unified spent_keys set once s is revealed by a spend.
Hash256 serialFromSecret(const SerialSecret& s);

// The committed serial message: 32 bytes → 32 byte-valued coefficients
// (injective, small-norm). The remaining kD − 32 coefficients stay zero.
Poly serialSecretToPoly(const SerialSecret& s);

// leaf = Com(poly(s); r) — the Phase 3 pool leaf.
Commitment commitSerial(const CommitKey& key, const SerialSecret& s,
                        const Randomness& r);

}  // namespace Lattice
}  // namespace CryptoPQ
