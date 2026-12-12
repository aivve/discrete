// Local admission control for Compact-PQ RPC submissions.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include "CryptoNoteConfig.h"

namespace CryptoNote {

class CompactPqWorkBudget {
public:
  using Clock = std::chrono::steady_clock;

  bool reserve(uint64_t weight, Clock::time_point now = Clock::now()) {
    std::lock_guard<std::mutex> guard(mutex);
    if (weight > capacity - inFlight) return false;
    const auto debt = debtUntil > now ? debtUntil - now : Clock::duration::zero();
    if (debt > unitTime * static_cast<int64_t>(capacity - inFlight - weight)) return false;
    inFlight += weight;
    return true;
  }

  void finish(uint64_t reserved, uint64_t wasted, Clock::time_point now = Clock::now()) {
    std::lock_guard<std::mutex> guard(mutex);
    inFlight -= reserved;
    // Only actual verification work which did not add a pool entry incurs debt.
    // Recover one block's verification budget in one target block interval.
    debtUntil = std::min(now + unitTime * static_cast<int64_t>(capacity),
        std::max(now, debtUntil) + unitTime * static_cast<int64_t>(std::min(wasted, capacity)));
  }

private:
  static constexpr uint64_t capacity = parameters::COMPACT_PQ_PEER_WORK_BUDGET;
  static constexpr auto unitTime = std::chrono::milliseconds(parameters::DIFFICULTY_TARGET * 1000 /
      parameters::PQ_COMPACT_BLOCK_VERIFY_BUDGET);
  std::mutex mutex;
  uint64_t inFlight = 0;
  Clock::time_point debtUntil{};
};

} // namespace CryptoNote
