// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.

#pragma once

#include <cstdint>

namespace CryptoNote {

// Activation heights of the pending upgrade (parameters::PQ_TRANSCRIPT_V2_HEIGHT,
// parameters::PQ_GROUPED_AUTH_HEIGHT and their _TESTNET twins). They come from the
// Currency, so mainnet, testnet and test chains each run their own schedule and
// consensus and wallets read the same one. The defaults are "never": a caller that
// does not set them signs and validates under today's rules.
struct PqUpgradeHeights {
  uint32_t transcriptV2 = 0xFFFFFFFFu;
  uint32_t groupedAuth  = 0xFFFFFFFFu;
  // RECOVERY_ONLY for ML-DSA-65 (auth-resilience spec v0.6, section 8): from
  // this height the ML-DSA normal path is refused, and TX_PQ_RECOVERY becomes
  // valid once the activation is parameters::PQ_RECOVERY_ACTIVATION_DEPTH deep.
  // Unscheduled on every network; a drill sets it explicitly.
  uint32_t recoveryOnly = 0xFFFFFFFFu;
  // SINGLE policy outputs (parameters::PQ_SINGLE_HEIGHT): from this height an
  // input may spend an output committed to a SINGLE policy, signed with
  // SLH-DSA-SHAKE-192s over transcript v3. Never below groupedAuth.
  uint32_t single       = 0xFFFFFFFFu;
};

}  // namespace CryptoNote
