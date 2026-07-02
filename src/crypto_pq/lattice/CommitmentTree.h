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

// Append-only SHA3-256 Merkle tree over shielded coin commitments — the Phase 3
// pool data model. Leaves are appended in consensus order ((height, txIndex,
// outIndex) of shielded outputs, per the feasibility review), the root anchors
// a pool window for the membership proof, and paths let a wallet check its own
// coin's inclusion. Domain-separated leaf/node hashing prevents second-preimage
// splices between the two levels.
//
// The membership PROOF itself does not traverse this tree at launch (the
// one-out-of-many runs over a flat window of leaves); the tree exists from the
// start so a later accumulator/path-in-NIZK upgrade is a proof-system swap,
// not a data-model migration.
//
// *** GROUNDWORK — NOT CONSENSUS. ***

#include <cstdint>
#include <vector>

#include "../PqHash.h"

namespace CryptoPQ {
namespace Lattice {

class CommitmentTree {
public:
  // Append a leaf (serialized coin-commitment bytes); returns its index.
  std::size_t append(const std::vector<uint8_t>& leafData);

  std::size_t size() const { return leaves_.size(); }

  // Root over the current leaf set. Empty tree has the all-zero root.
  Hash256 root() const;

  // Sibling path for `index`, bottom-up. Each step carries the sibling hash
  // and whether the sibling is on the right.
  struct PathStep {
    Hash256 sibling;
    bool siblingOnRight;
  };
  std::vector<PathStep> path(std::size_t index) const;

  static Hash256 hashLeaf(const std::vector<uint8_t>& leafData);
  static bool verifyPath(const Hash256& leafHash,
                         const std::vector<PathStep>& path, const Hash256& root);

private:
  std::vector<Hash256> leaves_;
};

}  // namespace Lattice
}  // namespace CryptoPQ
