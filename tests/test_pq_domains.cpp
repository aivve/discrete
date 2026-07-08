// Copyright (c) 2026, The Discrete developers
//
// Pinning test for every consensus-critical constant in the Discrete PQ
// transaction family.  Any change to a value below is a hard fork.
//
// ── HOW THIS TEST WORKS ──────────────────────────────────────────────────────
// Each EXPECT_STREQ / EXPECT_EQ compares the live C++ constant against a
// string literal embedded in this file.  Renaming the constant, typo-editing
// its value, OR editing the literal here both cause a CI failure — the two
// sides are independent witnesses that must agree.
//
// The static_asserts fire at compile time; the gtest assertions provide a
// human-readable failure message at run time.
// ─────────────────────────────────────────────────────────────────────────────

#include "gtest/gtest.h"

#include "crypto_pq/PqDerive.h"   // kDomain*, kReservedCtMask
#include "crypto_pq/PqSeed.h"     // kDomainViewRoot, kDomainSpendRoot
#include "crypto_pq/PqCt.h"       // Phase 2 draft: kDomainCt*, PQ_CT_* sizes
#include "crypto_pq/PqShield.h"   // Phase 3 draft: kDomainShield*, PQ_SHIELD_*
#include "CryptoNote.h"           // PQ_*_SIZE
#include "CryptoNoteConfig.h"     // TRANSACTION_VERSION_1
#include "PqTxType.h"             // TX_COINBASE, TX_PQ, TX_FREE_REG

#include <cstring>

using namespace CryptoPQ;
using namespace CryptoNote;

static_assert(parameters::MAX_TRANSACTION_SIZE_LIMIT == parameters::MAX_PQ_TX_SIZE_V2,
              "node admission tx size cap must equal the largest TX_PQ consensus cap (v2)");

// ===========================================================================
// Compile-time guards (fire immediately on any change)
// ===========================================================================

static_assert(PQ_KEM_CIPHERTEXT_SIZE == 1088,
              "PQ_KEM_CIPHERTEXT_SIZE changed — hard fork");
static_assert(PQ_ENC_PAYLOAD_SIZE    == 56,
              "PQ_ENC_PAYLOAD_SIZE changed — hard fork");
static_assert(PQ_AUTH_PUB_SIZE       == 1952,
              "PQ_AUTH_PUB_SIZE changed — hard fork");
static_assert(PQ_RHO_SIZE            == 32,
              "PQ_RHO_SIZE changed — hard fork");
static_assert(PQ_SIGNATURE_SIZE      == 3309,
              "PQ_SIGNATURE_SIZE changed — hard fork");

static_assert(TRANSACTION_VERSION_1 == 1,
              "TRANSACTION_VERSION_1 changed — hard fork");

static_assert(TX_COINBASE == 0x00, "TX_COINBASE changed — hard fork");
static_assert(TX_PQ       == 0x01, "TX_PQ changed — hard fork");
// 0x02 is permanently reserved (never-deployed legacy bridge subtype); it has no
// named constant and consensus rejects it as an unknown PQ subtype.
static_assert(TX_FREE_REG == 0x03, "TX_FREE_REG changed — hard fork");

// ===========================================================================
// Run-time byte-exact pins for domain strings
// ===========================================================================

TEST(PqDomains, DeriveDomainStrings) {
    // kDomainInputsHash — used in inputsHash()
    EXPECT_STREQ(kDomainInputsHash,  "discrete-pq-inputs-hash-v1");
    EXPECT_EQ(std::strlen(kDomainInputsHash), 26u);

    // kDomainOutContext — used in outContext()
    EXPECT_STREQ(kDomainOutContext,  "discrete-pq-out-context-v1");
    EXPECT_EQ(std::strlen(kDomainOutContext), 26u);

    // kDomainAeadKey — used in deriveAeadKey()
    EXPECT_STREQ(kDomainAeadKey,     "discrete-pq-aead-key-v1");
    EXPECT_EQ(std::strlen(kDomainAeadKey), 23u);

    // kDomainSpendCommit — used in spendCommit()
    EXPECT_STREQ(kDomainSpendCommit, "discrete-pq-spend-commit-v1");
    EXPECT_EQ(std::strlen(kDomainSpendCommit), 27u);

    // kDomainNullifier — used in nullifier()
    EXPECT_STREQ(kDomainNullifier,   "discrete-pq-nullifier-v1");
    EXPECT_EQ(std::strlen(kDomainNullifier), 24u);

    // kDomainTxSign — used in txSigningDigest()
    EXPECT_STREQ(kDomainTxSign,      "discrete-pq-tx-sign-v1");
    EXPECT_EQ(std::strlen(kDomainTxSign), 22u);

    // kDomainCoinbaseRho — used in coinbaseRho() (identity-bound mining)
    EXPECT_STREQ(kDomainCoinbaseRho, "discrete-coinbase-rho-v1");
    EXPECT_EQ(std::strlen(kDomainCoinbaseRho), 24u);
}

TEST(PqDomains, SeedDomainStrings) {
    // kDomainViewRoot — HKDF info for view keypair seed derivation
    EXPECT_STREQ(kDomainViewRoot,    "discrete-pq-view-root-v1");
    EXPECT_EQ(std::strlen(kDomainViewRoot), 24u);

    // kDomainSpendRoot — HKDF info for spend keypair seed derivation
    EXPECT_STREQ(kDomainSpendRoot,   "discrete-pq-spend-root-v1");
    EXPECT_EQ(std::strlen(kDomainSpendRoot), 25u);

    // kDomainDepositSpendRoot — HKDF info prefix for the Spec-1 deposit spend-key
    // family (followed by LE32(index)). CEMENTED recovery contract.
    EXPECT_STREQ(kDomainDepositSpendRoot, "discrete-pq-deposit-spend-v1");
    EXPECT_EQ(std::strlen(kDomainDepositSpendRoot), 28u);
}

TEST(PqDomains, ReservedCtMaskNotReused) {
    // kReservedCtMask was reserved through Phase 1 and is ACTIVATED by the
    // Phase 2 draft (PqCt: blindSeed derivation). It must never collide with
    // any Phase 1 tag.  This test is belt-and-braces over the existing check in
    // test_pq_derive.cpp::ReservedCtMaskNamespaceUnused.
    EXPECT_STREQ(kReservedCtMask, "discrete-pq-ct-mask-v1");
    EXPECT_EQ(std::strlen(kReservedCtMask), 22u);

    const char* phase1[] = {
        kDomainInputsHash, kDomainOutContext, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
    };
    for (const char* tag : phase1) {
        EXPECT_STRNE(tag, kReservedCtMask) << "collision with reserved tag: " << tag;
    }
}

TEST(PqDomains, Phase2DraftDomainStrings) {
    // Phase 2 (hidden amounts) draft tags — DRAFT-normative on this branch;
    // they join the frozen table when the v2 wire is frozen. Every tag must be
    // pairwise-distinct and distinct from every Phase 1 / reserved tag.
    EXPECT_STREQ(kDomainCtCommitRoot,  "discrete-pq-ct-commit-root-v1");
    EXPECT_STREQ(kDomainCtSpendCommit, "discrete-pq-ct-spend-commit-v1");
    EXPECT_STREQ(kDomainCtTxSign,      "discrete-pq-ct-tx-sign-v1");
    EXPECT_STREQ(kCtCommitKeySeedTag,  "discrete-pq-ct-commit-key-seed-v1");
    EXPECT_STREQ(Lattice::kDomainLatticeMatrix,  "discrete-pq-ct-matrix-v1");
    EXPECT_STREQ(Lattice::kDomainFsOpening,      "discrete-pq-ct-fs-open-v1");
    EXPECT_STREQ(Lattice::kDomainFsBalance,      "discrete-pq-ct-fs-balance-v1");
    EXPECT_STREQ(Lattice::kDomainFsOneOutOfMany, "discrete-pq-ct-fs-ooom-v1");

    const char* all[] = {
        // Phase 1 + reserved
        kDomainInputsHash, kDomainOutContext, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        kDomainDepositSpendRoot, kReservedShieldedSerial,
        // Phase 2 draft
        kReservedCtMask, kDomainCtCommitRoot, kDomainCtSpendCommit,
        kDomainCtTxSign, kCtCommitKeySeedTag,
        Lattice::kDomainLatticeMatrix, Lattice::kDomainFsOpening,
        Lattice::kDomainFsBalance, Lattice::kDomainFsOneOutOfMany,
        // Vector commit-key expansion domain (module-local constant in
        // LatticeCommit.cpp; pinned here as a literal).
        "discrete-pq-ct-matrix-vec-v1",
    };
    const size_t n = sizeof(all) / sizeof(all[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            EXPECT_STRNE(all[i], all[j]) << "domain tag collision: " << all[i];
        }
    }
}

TEST(PqDomains, Phase2DraftSizeConstants) {
    // v2 wire blob sizes (DRAFT). The wire header and the crypto layer pin
    // them independently; PqValidation.cpp static_asserts they agree.
    // Value commitment = (kMu + 1) polys x 256 x 48 bits; kMu = 3 -> 6144 B.
    EXPECT_EQ(CryptoNote::PQ_CT_COMMIT_SIZE,     6144u);
    EXPECT_EQ(CryptoNote::PQ_ENC_PAYLOAD_CT_SIZE,  57u);
    // Hidden payload = rho (32) || LE64(T) (8) || denomIdx (1) + 16-byte tag.
    EXPECT_EQ(32u + 8u + 1u + 16u, CryptoNote::PQ_ENC_PAYLOAD_CT_SIZE);
    EXPECT_EQ(static_cast<unsigned>(TRANSACTION_VERSION_2), 2u);
    EXPECT_EQ(parameters::MAX_PQ_TX_SIZE_V2, 2048u * 1024u);
    EXPECT_EQ(parameters::MAX_PQ_HIDDEN_OUTPUTS_PER_TX, 16u);
}

TEST(PqDomains, Phase3DraftDomainStrings) {
    // Phase 3 (shielded coins / untraceable spends) draft tags — DRAFT-normative
    // on this branch. The pair-proof Fiat-Shamir domains are module-local
    // constants in LatticeLogOneOutOfMany.cpp; pinned here as literals, same as
    // the vec-key expansion domain below.
    EXPECT_STREQ(kDomainShieldSerialSecret, "discrete-pq-shield-serial-secret-v1");
    EXPECT_STREQ(kDomainShieldLeafMask,     "discrete-pq-shield-leaf-mask-v1");
    EXPECT_STREQ(kDomainShieldCommitRoot,   "discrete-pq-shield-commit-root-v1");

    const char* all[] = {
        // Phase 1 + reserved
        kDomainInputsHash, kDomainOutContext, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        kDomainDepositSpendRoot, kReservedShieldedSerial,
        // Phase 2 draft
        kReservedCtMask, kDomainCtCommitRoot, kDomainCtSpendCommit,
        kDomainCtTxSign, kCtCommitKeySeedTag,
        Lattice::kDomainLatticeMatrix, Lattice::kDomainFsOpening,
        Lattice::kDomainFsBalance, Lattice::kDomainFsOneOutOfMany,
        "discrete-pq-ct-matrix-vec-v1",
        "discrete-pq-ct-fs-gk-v1",
        "discrete-pq-ct-fs-gk-agg-v1",
        // Phase 3 draft
        kDomainShieldSerialSecret, kDomainShieldLeafMask, kDomainShieldCommitRoot,
        "discrete-pq-ct-fs-gk2-v1",
        "discrete-pq-ct-fs-gk2-agg1-v1",
        "discrete-pq-ct-fs-gk2-agg2-v1",
    };
    const size_t n = sizeof(all) / sizeof(all[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            EXPECT_STRNE(all[i], all[j]) << "domain tag collision: " << all[i];
        }
    }
}

TEST(PqDomains, Phase3DraftParameters) {
    // Launch window bound and the two spend-proof witness bounds (statement
    // parameters — a change re-shapes every serialized spend proof).
    EXPECT_EQ(PQ_SHIELD_MAX_WINDOW, 64u);
    EXPECT_EQ(PQ_SHIELD_LEAF_WITNESS_BOUND, 1u);
    EXPECT_EQ(PQ_SHIELD_VALUE_WITNESS_BOUND, 2u);
    // The k = 6 / witness-bound-2 aggregate leg must stay inside the mask
    // envelope maskGamma < q/4 — the constraint that pins the window at 64.
    const auto agg = Lattice::gkAggregateBounds(6, PQ_SHIELD_VALUE_WITNESS_BOUND);
    EXPECT_LT(agg.maskGamma, Lattice::kQ / 4);
    const auto agg7 = Lattice::gkAggregateBounds(7, PQ_SHIELD_LEAF_WITNESS_BOUND);
    EXPECT_GE(agg7.maskGamma, Lattice::kQ / 4);  // k = 7 is out for ANY bound
}

TEST(PqDomains, ReservedShieldedSerialNotReused) {
    // kReservedShieldedSerial is reserved for Phase 3 (shielded-spend serials).
    // The serial S = H_lat(s) shares the unified spent-marker set with Phase-1
    // nullifiers, separated ONLY by this derivation domain — so this no-collision
    // guarantee is precisely what stops a serial from ever being replayable as a
    // plain nullifier (or vice versa). Must also stay distinct from the Phase-2
    // reserved CT mask.
    EXPECT_STREQ(kReservedShieldedSerial, "discrete-pq-serial-v1");
    EXPECT_EQ(std::strlen(kReservedShieldedSerial), 21u);

    const char* phase12[] = {
        kDomainInputsHash, kDomainOutContext, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        kDomainDepositSpendRoot, kReservedCtMask,
    };
    for (const char* tag : phase12) {
        EXPECT_STRNE(tag, kReservedShieldedSerial)
            << "collision with reserved serial tag: " << tag;
    }
}

TEST(PqDomains, SizeConstants) {
    EXPECT_EQ(PQ_KEM_CIPHERTEXT_SIZE, 1088u);
    EXPECT_EQ(PQ_ENC_PAYLOAD_SIZE,      56u);
    EXPECT_EQ(PQ_AUTH_PUB_SIZE,       1952u);
    EXPECT_EQ(PQ_RHO_SIZE,              32u);
    EXPECT_EQ(PQ_SIGNATURE_SIZE,       3309u);
}

TEST(PqDomains, TransactionSizeCap) {
    EXPECT_EQ(parameters::MAX_PQ_TX_SIZE, 256u * 1024u);
    // Node admission follows the LARGEST consensus tier (v2 hidden amounts).
    EXPECT_EQ(parameters::MAX_TRANSACTION_SIZE_LIMIT, parameters::MAX_PQ_TX_SIZE_V2);
}

TEST(PqDomains, TransactionVersion) {
    EXPECT_EQ(static_cast<unsigned>(TRANSACTION_VERSION_1), 1u);
}

TEST(PqDomains, TxSubtypes) {
    EXPECT_EQ(static_cast<unsigned>(TX_COINBASE), 0x00u);
    EXPECT_EQ(static_cast<unsigned>(TX_PQ),       0x01u);
    // 0x02 stays reserved (no named constant; consensus rejects it as unknown).
    EXPECT_EQ(static_cast<unsigned>(TX_FREE_REG), 0x03u);
}

TEST(PqDomains, AeadParameters) {
    // The AEAD instantiation is normative: any change is a wire-format break.
    // Plaintext = rho (32) || LE64(T) (8) = 40 bytes -> ciphertext 40 bytes + 16-byte tag = 56.
    constexpr std::size_t kRhoBytes     = 32;
    constexpr std::size_t kTBytes       = 8;
    constexpr std::size_t kTagBytes     = 16;
    constexpr std::size_t kNonceBytes   = 12;
    constexpr std::size_t kAadBytes     = 40;  // outContext (32) || LE64(amount) (8)

    EXPECT_EQ(kRhoBytes + kTBytes + kTagBytes, PQ_ENC_PAYLOAD_SIZE);
    EXPECT_EQ(kNonceBytes, 12u);
    EXPECT_EQ(kAadBytes,   40u);
}

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
