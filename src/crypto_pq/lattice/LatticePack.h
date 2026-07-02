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

// Bit-packed wire serialization for lattice proofs. Every transmitted
// coefficient is packed at its actual information width:
//   * norm-bounded responses (‖·‖∞ ≤ B): centered value + B, in
//     ceil(log2(2B+1)) bits — ~20 bits instead of a 64-bit word;
//   * commitment coefficients (uniform mod q): 48 bits (q < 2^48).
// This alone is a ~2.5–3x size cut over word-aligned serialization; the
// structural cut (log-N vs linear proofs) lives in LatticeLogOneOutOfMany.

#include <cstdint>
#include <vector>

#include "LatticeRing.h"

namespace CryptoPQ {
namespace Lattice {

// Bits needed for a value in [0, 2*bound] (a centered coefficient shifted
// non-negative).
unsigned bitsForBound(uint64_t bound);
// Bits needed for a full-range coefficient in [0, q).
unsigned bitsForQ();

class BitWriter {
public:
  void write(uint64_t v, unsigned bits);
  const std::vector<uint8_t>& bytes() const { return bytes_; }
  std::vector<uint8_t> take() { return std::move(bytes_); }

private:
  std::vector<uint8_t> bytes_;
  unsigned bitFill_ = 0;  // bits used in the last byte
};

class BitReader {
public:
  explicit BitReader(const std::vector<uint8_t>& bytes) : bytes_(bytes) {}
  // Reads `bits` bits; sets ok()==false (and returns 0) past the end.
  uint64_t read(unsigned bits);
  bool ok() const { return ok_; }

private:
  const std::vector<uint8_t>& bytes_;
  std::size_t bitPos_ = 0;
  bool ok_ = true;
};

// Norm-bounded poly: coefficients centered in [-bound, bound].
// packPolyCentered fails (returns false) if any coefficient is out of bound;
// unpackPolyCentered fails on truncated input or out-of-range value.
bool packPolyCentered(BitWriter& w, const Poly& p, uint64_t bound);
bool unpackPolyCentered(BitReader& r, Poly& p, uint64_t bound);

// Full-range poly: coefficients in [0, q) at 48 bits each.
void packPolyFull(BitWriter& w, const Poly& p);
bool unpackPolyFull(BitReader& r, Poly& p);

}  // namespace Lattice
}  // namespace CryptoPQ
