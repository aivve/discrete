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

#include "LatticePack.h"

namespace CryptoPQ {
namespace Lattice {

unsigned bitsForBound(uint64_t bound) {
  const uint64_t range = 2 * bound;  // max shifted value
  unsigned bits = 1;
  while ((uint64_t(1) << bits) <= range) ++bits;
  return bits;
}

unsigned bitsForQ() {
  unsigned bits = 1;
  while ((uint64_t(1) << bits) < kQ) ++bits;
  return bits;  // 48 for the current q
}

void BitWriter::write(uint64_t v, unsigned bits) {
  while (bits > 0) {
    if (bitFill_ == 0) {
      bytes_.push_back(0);
    }
    const unsigned room = 8 - bitFill_;
    const unsigned take = bits < room ? bits : room;
    bytes_.back() |= static_cast<uint8_t>((v & ((uint64_t(1) << take) - 1))
                                          << bitFill_);
    v >>= take;
    bits -= take;
    bitFill_ = (bitFill_ + take) % 8;
  }
}

uint64_t BitReader::read(unsigned bits) {
  uint64_t v = 0;
  unsigned got = 0;
  while (got < bits) {
    const std::size_t byteIdx = bitPos_ / 8;
    if (byteIdx >= bytes_.size()) {
      ok_ = false;
      return 0;
    }
    const unsigned offset = bitPos_ % 8;
    const unsigned avail = 8 - offset;
    const unsigned take = (bits - got) < avail ? (bits - got) : avail;
    const uint64_t chunk = (bytes_[byteIdx] >> offset) & ((1u << take) - 1);
    v |= chunk << got;
    got += take;
    bitPos_ += take;
  }
  return v;
}

bool packPolyCentered(BitWriter& w, const Poly& p, uint64_t bound) {
  const unsigned bits = bitsForBound(bound);
  for (std::size_t i = 0; i < kD; ++i) {
    const int64_t c = centered(p.c[i]);
    if (c < -static_cast<int64_t>(bound) || c > static_cast<int64_t>(bound)) {
      return false;
    }
    w.write(static_cast<uint64_t>(c + static_cast<int64_t>(bound)), bits);
  }
  return true;
}

bool unpackPolyCentered(BitReader& r, Poly& p, uint64_t bound) {
  const unsigned bits = bitsForBound(bound);
  for (std::size_t i = 0; i < kD; ++i) {
    const uint64_t v = r.read(bits);
    if (!r.ok() || v > 2 * bound) {
      return false;
    }
    const int64_t c = static_cast<int64_t>(v) - static_cast<int64_t>(bound);
    p.c[i] = c < 0 ? kQ + static_cast<uint64_t>(c) : static_cast<uint64_t>(c);
  }
  return true;
}

void packPolyFull(BitWriter& w, const Poly& p) {
  const unsigned bits = bitsForQ();
  for (std::size_t i = 0; i < kD; ++i) {
    w.write(p.c[i], bits);
  }
}

bool unpackPolyFull(BitReader& r, Poly& p) {
  const unsigned bits = bitsForQ();
  for (std::size_t i = 0; i < kD; ++i) {
    const uint64_t v = r.read(bits);
    if (!r.ok() || v >= kQ) {
      return false;
    }
    p.c[i] = v;
  }
  return true;
}

}  // namespace Lattice
}  // namespace CryptoPQ
