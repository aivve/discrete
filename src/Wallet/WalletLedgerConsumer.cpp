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

#include "WalletLedgerConsumer.h"

#include <algorithm>
#include <condition_variable>
#include "INode.h"
#include <sstream>
#include "Transfers/SynchronizationState.h"

#include "CryptoNote.h"
#include "CryptoNoteConfig.h"
#include "Common/StringTools.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/TransactionApi.h"
#include "PqTxType.h"
#include "Transfers/CommonTypes.h"

namespace CryptoNote {


WalletLedgerConsumer::WalletLedgerConsumer(const PqWalletKeys& keys, const SynchronizationStart& syncStart,
                       Logging::ILogger& logger)
    : m_state(keys), m_syncStart(syncStart), m_logger(logger, "WalletLedgerConsumer") {}

WalletLedgerConsumer::WalletLedgerConsumer(const PqTrackingKeys& keys, const SynchronizationStart& syncStart,
                       Logging::ILogger& logger)
    : m_state(keys), m_syncStart(syncStart), m_logger(logger, "WalletLedgerConsumer") {}

struct WalletLedgerConsumer::HistoryRepair {
  std::mutex mutex;
  std::condition_variable wake;
  bool stopped = false;
  bool ready = false;
  std::error_code error;
  std::vector<Transaction> transactions;
};

WalletLedgerConsumer::~WalletLedgerConsumer() {
  stopHistoryRepair();
}

void WalletLedgerConsumer::stopHistoryRepair() {
  if (!m_historyRepair) return;
  {
    std::lock_guard<std::mutex> lock(m_historyRepair->mutex);
    m_historyRepair->stopped = true;
  }
  m_historyRepair->wake.notify_one();
  if (m_historyThread.joinable()) m_historyThread.join();
  m_historyRepair.reset();
}

void WalletLedgerConsumer::startHistoryRepair(INode& source) {
  if (m_historyRepair || !lockLedger()->pendingHistoryCount()) return;

  // Join the worker before destruction. Node callbacks own just the mailbox, never the wallet.
  try {
    auto state = std::make_shared<HistoryRepair>();
    m_historyThread = std::thread([state, consumer = this, node = &source] {
      try {
        unsigned delay = 1;
        size_t limit = INode::HISTORY_BATCH_SIZE;
        size_t resume = 0;
        for (;;) {
          auto ids = consumer->lockLedger()->confirmedHistoryRepairCandidates();
          if (ids.empty()) return;
          // After a failed batch, give the remaining IDs a turn before retrying
          // the same endpoint data. A single oversized reply must not starve them.
          resume %= ids.size();
          std::rotate(ids.begin(), ids.begin() + resume, ids.end());
          bool failed = false;
          for (size_t pos = 0; pos < ids.size(); pos += limit) {
            std::vector<Crypto::Hash> batch;
            {
              auto ledger = consumer->lockLedger();
              for (size_t i = pos; i < std::min(ids.size(), pos + limit); ++i) {
                const auto row = ledger->historyByTxid(ids[i]);
                if (row && row->historyPending) batch.push_back(ids[i]);
              }
            }
            if (batch.empty()) continue;
            {
              std::lock_guard<std::mutex> lock(state->mutex);
              if (state->stopped) return;
              state->ready = false;
            }
            node->getHistoryTransactions(batch, [state](std::error_code ec, std::vector<Transaction> txs) {
              std::lock_guard<std::mutex> lock(state->mutex);
              if (state->stopped) return;
              state->error = ec;
              state->transactions = std::move(txs);
              state->ready = true;
              state->wake.notify_one();
            });
            std::unique_lock<std::mutex> lock(state->mutex);
            state->wake.wait(lock, [&] { return state->ready || state->stopped; });
            if (state->stopped || state->error == std::errc::operation_not_supported) return;
            if (state->error) {
              // Stop the pass on transport failure. Reduce the response size
              // on retry, including when one large batch exceeds the RPC cap.
              resume += pos + batch.size();
              failed = true;
              break;
            }
            auto txs = std::move(state->transactions);
            lock.unlock();
            for (const auto& tx : txs) {
              const auto id = getObjectHash(tx);
              if (std::find(batch.begin(), batch.end(), id) == batch.end()) continue;
              // Re-check the live attribution under the ledger lock after
              // the round trip. Normal cache saves retain each repaired row.
              consumer->lockLedger()->repairConfirmedHistory(tx);
            }
          }
          const size_t remaining = consumer->lockLedger()->pendingHistoryCount();
          if (!remaining) return;
          // Do not immediately replay a large unanswered pass. A single
          // partial batch starts at one second; larger backlogs wait longer.
          if (!failed) {
            const size_t batches = (remaining + INode::HISTORY_BATCH_SIZE - 1) / INode::HISTORY_BATCH_SIZE;
            delay = std::max(delay, static_cast<unsigned>(std::min<size_t>(60, batches)));
          }
          if (!failed) resume = 0;
          limit = failed ? std::max<size_t>(1, limit / 2) : INode::HISTORY_BATCH_SIZE;
          std::unique_lock<std::mutex> lock(state->mutex);
          if (state->wake.wait_for(lock, std::chrono::seconds(delay), [&] { return state->stopped; })) return;
          delay = std::min(60u, delay * 2);
        }
      } catch (const std::exception&) {
        // Preserve the pending mark and the original row if the node shuts
        // down or worker resources are exhausted. A later open can resume.
      }
    });
    m_historyRepair = std::move(state);
  } catch (const std::exception& e) {
    m_logger(Logging::WARNING) << "Could not start history repair: " << e.what();
  }
}

std::optional<PqWalletTransaction> WalletLedgerConsumer::historyEntry(size_t index) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (index >= m_state.historyCount()) return std::nullopt;
  return m_state.history()[index];
}

std::optional<PqWalletTransaction> WalletLedgerConsumer::historyEntry(const Crypto::Hash& id) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (const auto* row = m_state.historyByTxid(id)) return *row;
  return std::nullopt;
}

std::optional<size_t> WalletLedgerConsumer::historyIndex(const Crypto::Hash& id) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (const auto* row = m_state.historyByTxid(id)) return static_cast<size_t>(row - m_state.history().data());
  return std::nullopt;
}

std::vector<PqWalletTransaction> WalletLedgerConsumer::historySnapshot() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_state.history();
}

SynchronizationStart WalletLedgerConsumer::getSyncStart() {
  return m_syncStart;
}

PqBalanceSnapshot WalletLedgerConsumer::balanceSnapshot() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  const auto available = m_state.spendableBalance();
  const auto pending = m_state.pendingBalance();
  return {available, pending, m_state.balance() - available - pending, m_state.lastScannedHeight()};
}

PqBatchBalanceSnapshot WalletLedgerConsumer::batchBalanceSnapshot(const std::vector<uint32_t>& buckets) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_state.batchBalanceSnapshot(buckets);
}

void WalletLedgerConsumer::restoreKnownPoolTxIdsFromState() {
  std::lock_guard<std::mutex> lock(m_mutex);
  rebuildKnownPoolTxIds();
}

bool WalletLedgerConsumer::restoreScanCache(SynchronizationState& cursor, const std::string& cursorBlob,
                                           const std::string& ledgerBlob) {
  std::lock_guard<std::mutex> lock(m_mutex);
  try {
    if (!cursorBlob.empty() && !ledgerBlob.empty()) {
      std::istringstream cursorStream(cursorBlob), ledgerStream(ledgerBlob);
      cursor.load(cursorStream);
      m_state.load(ledgerStream);
      const auto count = cursor.getHeight();
      if (cursorStream && ledgerStream && m_state.lastScannedHeight() == (count ? count - 1 : 0)) {
        rebuildKnownPoolTxIds();
        return true;
      }
    }
  } catch (const std::exception& e) {
    m_logger(Logging::WARNING) << "Cannot restore wallet scan checkpoint: " << e.what();
  }
  if (cursor.getHeight() != 0) cursor.detach(0);
  m_state.clearScanCache();
  rebuildKnownPoolTxIds();
  return cursorBlob.empty() && ledgerBlob.empty();
}

void WalletLedgerConsumer::rebuildKnownPoolTxIds() {
  m_poolTxs.clear();
  for (const auto& row : m_state.history()) {
    if (row.height == WalletLedger::UNCONFIRMED_HEIGHT) {
      m_poolTxs.insert(row.txid);
    }
  }

  // Current caches have history rows, but derive from outputs as well so a
  // pre-history cache can still recover pool tracking instead of stranding a
  // reservation until a full rescan.
  for (const auto& output : m_state.outputs()) {
    if (output.height == WalletLedger::UNCONFIRMED_HEIGHT) {
      m_poolTxs.insert(output.txid);
    }
    if (output.spent &&
        output.spentHeight == WalletLedger::UNCONFIRMED_HEIGHT &&
        output.spentTxid != Crypto::Hash{}) {
      m_poolTxs.insert(output.spentTxid);
      for (const auto& other : output.otherPendingSpenders) {
        m_poolTxs.insert(other);
      }
    }
  }
}

bool WalletLedgerConsumer::scanReader(const ITransactionReader& reader, uint32_t height, uint64_t timestamp) {
  // The synchronizer hands us prefix-only readers; getTransactionData() returns
  // the serialized TransactionPrefix. That carries everything PQ scanning needs
  // (PQ input signatures live inside the inputs). Non-PQ transactions are
  // rejected cheaply inside WalletLedger (version gate).
  BinaryArray blob = reader.getTransactionData();
  TransactionPrefix prefix;
  if (!fromBinaryArray(prefix, blob)) {
    m_logger(Logging::TRACE) << "skipping transaction that failed to parse";
    return false;
  }
  if (prefix.version < TRANSACTION_VERSION_1) {
    return false;
  }
  Crypto::Hash txid = reader.getTransactionHash();
  bool affected = m_state.processTransaction(prefix, txid, height, timestamp);
  // A confirmed transaction leaves the known-pool set. Otherwise a reorg that
  // returns it to the daemon's pool before any pool-deletion notice would show
  // neither an addition nor a deletion, and the receipt would vanish instead of
  // returning as pending. A later pool sighting of a confirmed transaction is a
  // no-op in the ledger, so clearing it is safe for every transaction type.
  if (affected && height != WalletLedger::UNCONFIRMED_HEIGHT) {
    m_poolTxs.erase(txid);
  }
  if (affected) {
    const PqWalletTransaction* row = m_state.historyByTxid(txid);
    m_logger(Logging::INFO) << "Ledger transaction " << Common::podToHex(txid)
        << ", state " << (height == WalletLedger::UNCONFIRMED_HEIGHT ? "pool" : "confirmed")
        << (height == WalletLedger::UNCONFIRMED_HEIGHT ? std::string() :
            std::string(", height ") + std::to_string(height))
        << (row ? (row->outgoing ? ", direction outgoing" : ", direction incoming") : "")
        << (row ? std::string(", net atomic units ") + std::to_string(row->netAmount) : "")
        << (row && row->fee != 0 ? std::string(", fee atomic units ") + std::to_string(row->fee) : "")
        << ", owned outputs " << m_state.ownedCount()
        << ", unspent " << m_state.unspentCount()
        << ", spendable inputs " << m_state.spendableInputs().size()
        << ", balance atomic units " << m_state.balance()
        << ", spendable atomic units " << m_state.spendableBalance()
        << ", history rows " << m_state.historyCount();
  }
  return affected;
}

uint32_t WalletLedgerConsumer::onNewBlocks(const CompleteBlock* blocks, uint32_t startHeight, uint32_t count) {
  if (count == 0) {
    return 0;
  }

  uint32_t processed = 0;
  std::size_t affectedTransactions = 0;
  uint32_t cursor = 0;
  std::vector<Crypto::Hash> blockHashes;
  blockHashes.reserve(count);
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    try {
      for (uint32_t i = 0; i < count; ++i) {
        const CompleteBlock& cb = blocks[i];
        uint32_t height = startHeight + i;
        if (cb.block.is_initialized()) {
          uint64_t timestamp = cb.block->timestamp;
          for (const auto& tx : cb.transactions) {
            if (tx) {
              if (scanReader(*tx, height, timestamp)) {
                ++affectedTransactions;
              }
            }
          }
        }
        blockHashes.push_back(cb.blockHash);
        ++processed;
        m_state.setLastScannedHeight(height);
      }
    } catch (const std::exception& e) {
      m_logger(Logging::ERROR, Logging::BRIGHT_RED)
          << "PQ scan failed at block " << (startHeight + processed) << ": " << e.what();
    }
    cursor = m_state.lastScannedHeight();
  }

  // Feed the wallet's block-hash list (the front-end's m_blockchain). Previously
  // this came from the classical TransfersConsumer's onBlocksAdded; the PQ consumer
  // is now the sole sync driver, so it must emit the block hashes it processed.
  if (!blockHashes.empty()) {
    m_observerManager.notify(&IBlockchainConsumerObserver::onBlocksAdded, this, blockHashes);
  }
  if (processed != 0) {
    m_logger(Logging::DEBUGGING) << "Ledger scan batch: blocks " << startHeight << "-"
        << (startHeight + processed - 1) << ", processed " << processed
        << ", affected transactions " << affectedTransactions
        << ", cursor " << cursor;
  }
  return processed;
}

void WalletLedgerConsumer::onBlockchainDetach(uint32_t height) {
  m_observerManager.notify(&IBlockchainConsumerObserver::onBlockchainDetach, this, height);
  std::lock_guard<std::mutex> lock(m_mutex);
  const std::size_t outputsBefore = m_state.ownedCount();
  const std::size_t unspentBefore = m_state.unspentCount();
  const std::size_t historyBefore = m_state.historyCount();
  const uint64_t balanceBefore = m_state.balance();
  m_state.rollbackToHeight(height);
  m_logger(Logging::WARNING, Logging::BRIGHT_YELLOW) << "Ledger rollback to height " << height
      << ": outputs " << outputsBefore << " -> " << m_state.ownedCount()
      << ", unspent " << unspentBefore << " -> " << m_state.unspentCount()
      << ", history " << historyBefore << " -> " << m_state.historyCount()
      << ", balance atomic units " << balanceBefore << " -> " << m_state.balance()
      << ", cursor " << m_state.lastScannedHeight();
}

std::error_code WalletLedgerConsumer::onPoolUpdated(
    const std::vector<std::unique_ptr<ITransactionReader>>& addedTransactions,
    const std::vector<Crypto::Hash>& deletedTransactions) {
  std::lock_guard<std::mutex> lock(m_mutex);
  for (const auto& tx : addedTransactions) {
    if (!tx) continue;
    addUnconfirmedIfNew(*tx);
  }
  for (const auto& h : deletedTransactions) {
    m_poolTxs.erase(h);
    // A tx that left the pool without being mined: undo its unconfirmed effects.
    // (If it was mined, its outputs/spends already carry a real height and are kept.)
    removeUnconfirmedFromState(h);
  }
  if (!addedTransactions.empty() || !deletedTransactions.empty()) {
    m_logger(Logging::DEBUGGING) << "Ledger pool update: added " << addedTransactions.size()
        << ", removed " << deletedTransactions.size()
        << ", tracked wallet transactions " << m_poolTxs.size();
  }
  return std::error_code();
}

std::unordered_set<Crypto::Hash> WalletLedgerConsumer::getKnownPoolTxIds() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_poolTxs;
}

std::error_code WalletLedgerConsumer::addUnconfirmedTransaction(const ITransactionReader& transaction) {
  std::lock_guard<std::mutex> lock(m_mutex);
  addUnconfirmedIfNew(transaction);
  return std::error_code();
}

void WalletLedgerConsumer::removeUnconfirmedTransaction(const Crypto::Hash& transactionHash) {
  std::lock_guard<std::mutex> lock(m_mutex);
  m_poolTxs.erase(transactionHash);
  removeUnconfirmedFromState(transactionHash);
}

bool WalletLedgerConsumer::addUnconfirmedIfNew(const ITransactionReader& transaction) {
  const Crypto::Hash transactionHash = transaction.getTransactionHash();
  if (m_poolTxs.count(transactionHash) != 0) {
    return false;
  }

  if (!scanReader(transaction, WalletLedger::UNCONFIRMED_HEIGHT, 0)) {
    return false;
  }

  m_poolTxs.insert(transactionHash);
  return true;
}

void WalletLedgerConsumer::removeUnconfirmedFromState(const Crypto::Hash& transactionHash) {
  const std::size_t outputsBefore = m_state.ownedCount();
  const std::size_t unspentBefore = m_state.unspentCount();
  const std::size_t historyBefore = m_state.historyCount();
  const uint64_t balanceBefore = m_state.balance();
  m_state.removeUnconfirmedTransaction(transactionHash);
  if (outputsBefore != m_state.ownedCount() || unspentBefore != m_state.unspentCount() ||
      historyBefore != m_state.historyCount()) {
    m_logger(Logging::INFO) << "Removed unconfirmed ledger transaction "
        << Common::podToHex(transactionHash)
        << ": outputs " << outputsBefore << " -> " << m_state.ownedCount()
        << ", unspent " << unspentBefore << " -> " << m_state.unspentCount()
        << ", history " << historyBefore << " -> " << m_state.historyCount()
        << ", balance atomic units " << balanceBefore << " -> " << m_state.balance();
  }
}

}  // namespace CryptoNote
