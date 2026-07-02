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

#include "LatticeRing.h"

#include <cassert>
#include <cstring>
#include <utility>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

extern "C" {
#include <oqs/sha3.h>
}

namespace CryptoPQ {
namespace Lattice {

uint64_t mulMod(uint64_t a, uint64_t b) {
#if defined(_MSC_VER) && defined(_M_X64)
  // a, b < q < 2^48 ⇒ the 128-bit product's high word is < 2^32 < q, which is
  // the precondition _udiv128 requires (quotient must fit 64 bits).
  unsigned __int64 hi;
  const unsigned __int64 lo = _umul128(a, b, &hi);
  unsigned __int64 rem;
  (void)_udiv128(hi, lo, kQ, &rem);
  return rem;
#else
  return static_cast<uint64_t>(
      static_cast<unsigned __int128>(a) * b % kQ);
#endif
}

uint64_t powMod(uint64_t base, uint64_t exp) {
  uint64_t r = 1;
  base %= kQ;
  while (exp) {
    if (exp & 1) r = mulMod(r, base);
    base = mulMod(base, base);
    exp >>= 1;
  }
  return r;
}

namespace {

// --- SHAKE-256 stream reader ------------------------------------------------
// Deterministic byte stream keyed by (seed, domain, LE64(nonce)).
class ShakeStream {
public:
  ShakeStream(const uint8_t* seed, std::size_t seedLen,
              const char* domain, const uint64_t* nonce) {
    OQS_SHA3_shake256_inc_init(&ctx_);
    OQS_SHA3_shake256_inc_absorb(&ctx_,
        reinterpret_cast<const uint8_t*>(domain), std::strlen(domain));
    if (nonce != nullptr) {
      uint8_t n[8];
      for (int i = 0; i < 8; ++i) n[i] = static_cast<uint8_t>((*nonce >> (8 * i)) & 0xFF);
      OQS_SHA3_shake256_inc_absorb(&ctx_, n, sizeof(n));
    }
    OQS_SHA3_shake256_inc_absorb(&ctx_, seed, seedLen);
    OQS_SHA3_shake256_inc_finalize(&ctx_);
  }
  ~ShakeStream() { OQS_SHA3_shake256_inc_ctx_release(&ctx_); }
  ShakeStream(const ShakeStream&) = delete;
  ShakeStream& operator=(const ShakeStream&) = delete;

  void read(uint8_t* out, std::size_t len) {
    OQS_SHA3_shake256_inc_squeeze(out, len, &ctx_);
  }
  uint8_t byte() {
    uint8_t b;
    read(&b, 1);
    return b;
  }
  // 48-bit little-endian chunk — the sampling granule for a 48-bit q.
  uint64_t u48() {
    uint8_t b[6];
    read(b, 6);
    uint64_t v = 0;
    for (int i = 0; i < 6; ++i) v |= static_cast<uint64_t>(b[i]) << (8 * i);
    return v;
  }

private:
  OQS_SHA3_shake256_inc_ctx ctx_;
};

// --- NTT machinery ----------------------------------------------------------
// Negacyclic NTT over Z_q[X]/(X^d+1): scale by powers of a primitive 2d-th
// root of unity psi, then a standard in-place radix-2 NTT with omega = psi^2.
// Tables are built once at first use from a deterministically found generator,
// and their defining properties are asserted (a test re-checks them).
struct NttTables {
  std::array<uint64_t, kD> psiPow;     // psi^i
  std::array<uint64_t, kD> psiInvPow;  // psi^-i
  std::array<uint64_t, kD> omegaPow;   // omega^i, omega = psi^2 (order d)
  std::array<uint64_t, kD> omegaInvPow;
  uint64_t dInv;

  NttTables() {
    // Find a generator g of Z_q^*: q − 1 = kQm1OddFactor·2^s, so it suffices
    // that g^((q-1)/2) != 1 and g^((q-1)/kQm1OddFactor) != 1.
    uint64_t g = 0;
    for (uint64_t cand = 2;; ++cand) {
      if (powMod(cand, (kQ - 1) / 2) != 1 &&
          powMod(cand, (kQ - 1) / kQm1OddFactor) != 1) {
        g = cand;
        break;
      }
    }
    const uint64_t psi = powMod(g, (kQ - 1) / (2 * kD));
    assert(powMod(psi, kD) == kQ - 1);  // primitive 2d-th root: psi^d = -1
    const uint64_t psiInv = powMod(psi, kQ - 2);
    const uint64_t omega = mulMod(psi, psi);
    const uint64_t omegaInv = powMod(omega, kQ - 2);
    uint64_t p = 1, pi = 1, w = 1, wi = 1;
    for (std::size_t i = 0; i < kD; ++i) {
      psiPow[i] = p;
      psiInvPow[i] = pi;
      omegaPow[i] = w;
      omegaInvPow[i] = wi;
      p = mulMod(p, psi);
      pi = mulMod(pi, psiInv);
      w = mulMod(w, omega);
      wi = mulMod(wi, omegaInv);
    }
    dInv = powMod(kD, kQ - 2);
  }
};

const NttTables& tables() {
  static const NttTables t;
  return t;
}

// In-place iterative radix-2 NTT (decimation in time) with the given root
// power table (omega for forward, omegaInv for inverse).
void nttInPlace(std::array<uint64_t, kD>& a, const std::array<uint64_t, kD>& wPow) {
  // Bit-reversal permutation.
  for (std::size_t i = 1, j = 0; i < kD; ++i) {
    std::size_t bit = kD >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) std::swap(a[i], a[j]);
  }
  for (std::size_t len = 2; len <= kD; len <<= 1) {
    const std::size_t step = kD / len;
    for (std::size_t i = 0; i < kD; i += len) {
      for (std::size_t k = 0; k < len / 2; ++k) {
        const uint64_t w = wPow[k * step];
        const uint64_t u = a[i + k];
        const uint64_t v = mulMod(a[i + k + len / 2], w);
        a[i + k] = addMod(u, v);
        a[i + k + len / 2] = subMod(u, v);
      }
    }
  }
}

}  // namespace

Poly polyAdd(const Poly& a, const Poly& b) {
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) r.c[i] = addMod(a.c[i], b.c[i]);
  return r;
}

Poly polySub(const Poly& a, const Poly& b) {
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) r.c[i] = subMod(a.c[i], b.c[i]);
  return r;
}

Poly polyNeg(const Poly& a) {
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) r.c[i] = a.c[i] == 0 ? 0 : kQ - a.c[i];
  return r;
}

Poly polyMul(const Poly& a, const Poly& b) {
  const NttTables& t = tables();
  std::array<uint64_t, kD> fa, fb;
  for (std::size_t i = 0; i < kD; ++i) {
    fa[i] = mulMod(a.c[i], t.psiPow[i]);
    fb[i] = mulMod(b.c[i], t.psiPow[i]);
  }
  nttInPlace(fa, t.omegaPow);
  nttInPlace(fb, t.omegaPow);
  for (std::size_t i = 0; i < kD; ++i) fa[i] = mulMod(fa[i], fb[i]);
  nttInPlace(fa, t.omegaInvPow);
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) {
    r.c[i] = mulMod(mulMod(fa[i], t.dInv), t.psiInvPow[i]);
  }
  return r;
}

Poly polyMulSchoolbook(const Poly& a, const Poly& b) {
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) {
    if (a.c[i] == 0) continue;
    for (std::size_t j = 0; j < kD; ++j) {
      const uint64_t prod = mulMod(a.c[i], b.c[j]);
      const std::size_t k = i + j;
      if (k < kD) {
        r.c[k] = addMod(r.c[k], prod);
      } else {
        r.c[k - kD] = subMod(r.c[k - kD], prod);  // X^d = -1
      }
    }
  }
  return r;
}

Poly polyScale(const Poly& a, uint64_t s) {
  Poly r;
  s %= kQ;
  for (std::size_t i = 0; i < kD; ++i) r.c[i] = mulMod(a.c[i], s);
  return r;
}

Poly polyConst(uint64_t v) {
  Poly r;
  r.c[0] = v % kQ;
  return r;
}

uint64_t polyInfNorm(const Poly& a) {
  uint64_t m = 0;
  for (std::size_t i = 0; i < kD; ++i) {
    const int64_t c = centered(a.c[i]);
    const uint64_t mag = static_cast<uint64_t>(c < 0 ? -c : c);
    if (mag > m) m = mag;
  }
  return m;
}

void polyAppendBytes(std::vector<uint8_t>& out, const Poly& a) {
  for (std::size_t i = 0; i < kD; ++i) {
    const uint64_t v = a.c[i];
    for (int b = 0; b < 8; ++b) {
      out.push_back(static_cast<uint8_t>((v >> (8 * b)) & 0xFF));
    }
  }
}

Poly polyUniform(const uint8_t* seed, std::size_t seedLen,
                 const char* domain, uint64_t nonce) {
  ShakeStream s(seed, seedLen, domain, &nonce);
  // Rejection bound: largest multiple of q below 2^48.
  const uint64_t bound = (uint64_t(1) << 48) / kQ * kQ;
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) {
    uint64_t v;
    do {
      v = s.u48();
    } while (v >= bound);
    r.c[i] = v % kQ;
  }
  return r;
}

Poly polyTernary(const uint8_t* seed, std::size_t seedLen,
                 const char* domain, uint64_t nonce) {
  ShakeStream s(seed, seedLen, domain, &nonce);
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) {
    uint8_t b;
    do {
      b = s.byte();
    } while (b >= 252);  // 252 = 84·3: keep the residue unbiased
    const uint8_t v = b % 3;  // 0, 1, 2
    r.c[i] = v == 2 ? kQ - 1 : v;  // {-1, 0, 1} mod q
  }
  return r;
}

Poly polyBox(const uint8_t* seed, std::size_t seedLen,
             const char* domain, uint64_t nonce, uint64_t bound) {
  ShakeStream s(seed, seedLen, domain, &nonce);
  const uint64_t range = 2 * bound + 1;  // bound < q/4 < 2^46 ⇒ range < 2^47
  const uint64_t rejectAt = (uint64_t(1) << 48) / range * range;
  Poly r;
  for (std::size_t i = 0; i < kD; ++i) {
    uint64_t v;
    do {
      v = s.u48();
    } while (v >= rejectAt);
    const int64_t centeredV =
        static_cast<int64_t>(v % range) - static_cast<int64_t>(bound);
    r.c[i] = centeredV < 0 ? kQ + static_cast<uint64_t>(centeredV)
                           : static_cast<uint64_t>(centeredV);
  }
  return r;
}

Poly polyChallenge(const uint8_t* seed, std::size_t seedLen, const char* domain) {
  ShakeStream s(seed, seedLen, domain, nullptr);
  // Dilithium-style: Fisher-Yates the kKappa nonzero positions, signs from the
  // stream.
  Poly r;
  std::array<std::size_t, kD> idx;
  for (std::size_t i = 0; i < kD; ++i) idx[i] = i;
  for (std::size_t i = 0; i < kKappa; ++i) {
    // Uniform j in [i, kD): rejection on a byte (kD = 256 keeps this simple).
    const std::size_t remaining = kD - i;
    const uint32_t bound = 256 / static_cast<uint32_t>(remaining) *
                           static_cast<uint32_t>(remaining);
    uint8_t b;
    do {
      b = s.byte();
    } while (b >= bound);
    const std::size_t j = i + (b % remaining);
    std::swap(idx[i], idx[j]);
    const uint8_t sign = s.byte() & 1;
    r.c[idx[i]] = sign ? 1 : kQ - 1;  // ±1
  }
  return r;
}

}  // namespace Lattice
}  // namespace CryptoPQ
