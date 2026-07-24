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

#include "PqDsa44.h"

#include <stdexcept>

extern "C" {
#include <oqs/sig_ml_dsa.h>
}

namespace CryptoPQ {

static_assert(kDsa44PublicKeyBytes   == OQS_SIG_ml_dsa_44_length_public_key,    "ML-DSA-44 pubkey size mismatch");
static_assert(kDsa44SecretKeyBytes   == OQS_SIG_ml_dsa_44_length_secret_key,    "ML-DSA-44 secret key size mismatch");
static_assert(kDsa44SignatureBytes   == OQS_SIG_ml_dsa_44_length_signature,     "ML-DSA-44 signature size mismatch");
static_assert(kDsa44KeypairSeedBytes == OQS_SIG_ml_dsa_44_length_keypair_seed,  "ML-DSA-44 keypair seed size mismatch");

std::pair<Dsa44PublicKey, Dsa44SecretKey> dsa44_keygen_from_seed(const Dsa44KeypairSeed& seed) {
    Dsa44PublicKey pub;
    Dsa44SecretKey sk;
    OQS_STATUS rc = OQS_SIG_ml_dsa_44_keypair_derand(pub.data(), sk.data(), seed.data());
    if (rc != OQS_SUCCESS) {
        throw std::runtime_error("OQS_SIG_ml_dsa_44_keypair_derand failed");
    }
    return {pub, sk};
}

Dsa44Signature dsa44_sign(const Dsa44SecretKey& sk, const void* msg, std::size_t msg_len) {
    Dsa44Signature sig;
    std::size_t    sig_len = sig.size();
    OQS_STATUS rc = OQS_SIG_ml_dsa_44_sign(
        sig.data(), &sig_len,
        static_cast<const uint8_t*>(msg), msg_len,
        sk.data());
    if (rc != OQS_SUCCESS) {
        throw std::runtime_error("OQS_SIG_ml_dsa_44_sign failed");
    }
    if (sig_len != kDsa44SignatureBytes) {
        // ML-DSA-44 signatures are fixed-length per FIPS 204. A different length
        // means the upstream library shipped something incompatible; the DNS
        // record layout assumes 2420 bytes, so fail loudly rather than emit a
        // record that no node can verify.
        throw std::runtime_error("ML-DSA-44 signature length mismatch");
    }
    return sig;
}

bool dsa44_verify(const Dsa44PublicKey& pub,
                  const void* msg, std::size_t msg_len,
                  const Dsa44Signature& sig) noexcept {
    OQS_STATUS rc = OQS_SIG_ml_dsa_44_verify(
        static_cast<const uint8_t*>(msg), msg_len,
        sig.data(), sig.size(),
        pub.data());
    return rc == OQS_SUCCESS;
}

}  // namespace CryptoPQ
