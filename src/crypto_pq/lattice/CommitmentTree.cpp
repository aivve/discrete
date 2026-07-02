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

#include "CommitmentTree.h"

namespace CryptoPQ {
namespace Lattice {

namespace {

// Domain-separation prefixes: 0x00 leaf, 0x01 interior node.
Hash256 hashNode(const Hash256& l, const Hash256& r) {
  uint8_t buf[1 + 32 + 32];
  buf[0] = 0x01;
  for (std::size_t i = 0; i < 32; ++i) buf[1 + i] = l[i];
  for (std::size_t i = 0; i < 32; ++i) buf[33 + i] = r[i];
  return sha3_256(buf, sizeof(buf));
}

// An odd node at the end of a level is promoted by pairing with the all-zero
// hash — a fixed public sentinel that no leaf can equal (leaves are
// domain-tagged 0x00 hashes of nonempty data).
Hash256 zeroHash() { return Hash256{}; }

}  // namespace

Hash256 CommitmentTree::hashLeaf(const std::vector<uint8_t>& leafData) {
  std::vector<uint8_t> buf;
  buf.reserve(1 + leafData.size());
  buf.push_back(0x00);
  buf.insert(buf.end(), leafData.begin(), leafData.end());
  return sha3_256(buf.data(), buf.size());
}

std::size_t CommitmentTree::append(const std::vector<uint8_t>& leafData) {
  leaves_.push_back(hashLeaf(leafData));
  return leaves_.size() - 1;
}

Hash256 CommitmentTree::root() const {
  if (leaves_.empty()) {
    return zeroHash();
  }
  std::vector<Hash256> level = leaves_;
  while (level.size() > 1) {
    std::vector<Hash256> next;
    next.reserve((level.size() + 1) / 2);
    for (std::size_t i = 0; i < level.size(); i += 2) {
      const Hash256 r = (i + 1 < level.size()) ? level[i + 1] : zeroHash();
      next.push_back(hashNode(level[i], r));
    }
    level = std::move(next);
  }
  return level[0];
}

std::vector<CommitmentTree::PathStep> CommitmentTree::path(std::size_t index) const {
  std::vector<PathStep> steps;
  std::vector<Hash256> level = leaves_;
  std::size_t pos = index;
  while (level.size() > 1) {
    PathStep step;
    if (pos % 2 == 0) {
      step.sibling = (pos + 1 < level.size()) ? level[pos + 1] : zeroHash();
      step.siblingOnRight = true;
    } else {
      step.sibling = level[pos - 1];
      step.siblingOnRight = false;
    }
    steps.push_back(step);

    std::vector<Hash256> next;
    next.reserve((level.size() + 1) / 2);
    for (std::size_t i = 0; i < level.size(); i += 2) {
      const Hash256 r = (i + 1 < level.size()) ? level[i + 1] : zeroHash();
      next.push_back(hashNode(level[i], r));
    }
    level = std::move(next);
    pos /= 2;
  }
  return steps;
}

bool CommitmentTree::verifyPath(const Hash256& leafHash,
                                const std::vector<PathStep>& path,
                                const Hash256& root) {
  Hash256 h = leafHash;
  for (const auto& step : path) {
    h = step.siblingOnRight ? hashNode(h, step.sibling)
                            : hashNode(step.sibling, h);
  }
  return h == root;
}

}  // namespace Lattice
}  // namespace CryptoPQ
