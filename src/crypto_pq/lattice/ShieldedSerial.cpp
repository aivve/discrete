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

#include "ShieldedSerial.h"

#include <cstring>

#include "../PqDerive.h"

namespace CryptoPQ {
namespace Lattice {

Hash256 serialFromSecret(const SerialSecret& s) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kReservedShieldedSerial,
             kReservedShieldedSerial + std::strlen(kReservedShieldedSerial));
  buf.insert(buf.end(), s.begin(), s.end());
  return sha3_256(buf.data(), buf.size());
}

Poly serialSecretToPoly(const SerialSecret& s) {
  Poly p;
  for (std::size_t i = 0; i < s.size(); ++i) {
    p.c[i] = s[i];  // byte-valued coefficients: small-norm message
  }
  return p;
}

Commitment commitSerial(const CommitKey& key, const SerialSecret& s,
                        const Randomness& r) {
  return commit(key, serialSecretToPoly(s), r);
}

}  // namespace Lattice
}  // namespace CryptoPQ
