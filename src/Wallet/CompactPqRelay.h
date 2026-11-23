#pragma once
#include "CompactPqSender.h"
#ifdef DISCRETE_COMPACT_PQ
#include <functional>
#include <system_error>
namespace CryptoNote {
class WalletLedgerConsumer;
using CompactPqRelayCallback=std::function<void(std::error_code)>;
using CompactPqRelay=std::function<void(const Transaction&,const CompactPqRelayCallback&)>;
// Caller holds its normal ledger lock. Reject stale selections before changing
// state; this reservation is also visible to the ordinary public spend path.
void reserveCompactPqTransaction(WalletLedgerConsumer&,const Transaction&);
// Reserve/drop callbacks acquire the engine's normal ledger lock. Node I/O runs
// outside it. Both callback errors and synchronous dispatch failures release the
// reservation. A confirmed transaction is retained by the consumer's drop logic.
void relayCompactPqTransaction(const Transaction&,const std::function<void()>& reserve,
  const std::function<void()>& rollback,const CompactPqRelay&);
}
#endif
