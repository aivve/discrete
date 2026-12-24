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

#include "PqSender.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <set>
#include <unordered_set>

#include "Common/SecureMemory.h"
#include "CryptoNoteConfig.h"
#include "CryptoNoteCore/CryptoNoteTools.h"  // toBinaryArray
#include "crypto_pq/PqSeed.h"                 // deriveDepositSpendKeys
#include "PqTxType.h"

namespace CryptoNote {

namespace {

namespace P = CryptoNote::parameters;

// Which spend key authorizes an input, as an opaque group id: inputs in one group
// are signed by the same ML-DSA key. Under SingleKeyIndex every output commits to
// the one wallet key; under AggregatedMultikey each deposit bucket has its own
// derived key, while primary and unattributed outputs share the wallet key. This
// mirrors the key choice in authForSelection below.
// The SINGLE policy is one key group of its own, outside the 32-bit deposit range.
constexpr uint64_t kSingleKeyGroup = 1ull << 32;

uint64_t keyGroupOf(const PqSpendInput& in, PqDepositScheme scheme) {
  if (in.single) {
    return kSingleKeyGroup;
  }
  if (scheme == PqDepositScheme::SingleKeyIndex || in.depositIndex == PQ_UNATTRIBUTED_DEPOSIT) {
    return PQ_PRIMARY_DEPOSIT;
  }
  return in.depositIndex;
}

// The wallet's own SINGLE destination: its view key and its policy.
PqSendOutput ownSingleDestination(const PqWalletKeys& keys) {
  PqSendOutput out{keys.viewPub, keys.spendPub, 0, 0, 0};
  out.toPolicy = true;
  out.recipientPolicyHash = CryptoPQ::singlePolicyHash(keys.seedMaster);
  return out;
}

// Per-input authority for any mix of forms. Legacy inputs are signed with ML-DSA,
// or proven with a xi-proof when `recovery`; SINGLE inputs with the SLH-DSA key
// derived from the seed (spec 6.4), never with a xi-proof.
std::vector<PqAnyInputAuth> anyAuthFor(const std::vector<PqSpendInput>& sel,
                                       const PqWalletKeys& keys, PqDepositScheme scheme,
                                       bool recovery) {
  std::vector<PqAnyInputAuth> auth(sel.size());
  bool singleDerived = false;
  CryptoPQ::SingleKeys single;
  for (std::size_t i = 0; i < sel.size(); ++i) {
    PqAnyInputAuth& a = auth[i];
    if (sel[i].single) {
      if (!singleDerived) {
        single = CryptoPQ::deriveSingleKeys(keys.seedMaster);
        singleDerived = true;
      }
      a.kind = PqAnyInputAuth::Kind::Single;
      a.policy = single.policy;
      a.slhPub = single.pk;
      a.slhSk = single.sk;
      continue;
    }
    const bool primary = keyGroupOf(sel[i], scheme) == PQ_PRIMARY_DEPOSIT;
    if (recovery) {
      a.kind = PqAnyInputAuth::Kind::XiProof;
      if (primary) {
        a.spendPub = keys.spendPub;
        a.xi = CryptoPQ::deriveSpendSeed(keys.seedMaster);
      } else {
        auto derived = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, sel[i].depositIndex);
        Tools::SecretLock scrubDerived(derived.second.data(), derived.second.size());
        a.spendPub = derived.first;
        a.xi = CryptoPQ::deriveDepositSpendSeed(keys.seedMaster, sel[i].depositIndex);
      }
    } else {
      a.kind = PqAnyInputAuth::Kind::MlDsa;
      if (primary) {
        a.spendPub = keys.spendPub;
        a.spendSk = keys.spendSk;
      } else {
        auto derived = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, sel[i].depositIndex);
        Tools::SecretLock scrubDerived(derived.second.data(), derived.second.size());
        a.spendPub = derived.first;
        a.spendSk = derived.second;
      }
    }
  }
  return auth;
}

// Consensus caps a transaction's inputs. The key cap bounds how many DISTINCT
// spend keys (and so ML-DSA signatures) one transaction may carry; the total cap
// bounds the inputs. Until grouped authorization activates
// (parameters::PQ_GROUPED_AUTH_HEIGHT) every input carries its own key, so the
// two are the same number and the key cap never binds first.
struct InputCaps {
  std::size_t totalInputs;
  std::size_t keyInputs;
};

InputCaps capsFor(const PqSigningContext& signing) {
  // Under grouped authorization only the first input of each key carries a key
  // and a signature; the rest are ~70-byte key references, so far more inputs fit.
  const std::size_t total = signing.groupedAuth
                                ? static_cast<std::size_t>(P::MAX_PQ_GROUPED_INPUTS_PER_TX)
                                : static_cast<std::size_t>(P::MAX_PQ_INPUTS_PER_TX);
  const std::size_t keys = signing.txType == TX_PQ_RECOVERY
                               ? static_cast<std::size_t>(P::MAX_XI_PROOFS_PER_TX)
                               : static_cast<std::size_t>(P::MAX_PQ_INPUTS_PER_TX);
  return {total, keys};
}

// Recovery authority for each selected input: its spend key and keygen seed.
std::vector<PqRecoveryAuth> recoveryAuthFor(const std::vector<PqSpendInput>& sel,
                                            const PqWalletKeys& keys, PqDepositScheme scheme) {
  std::vector<PqRecoveryAuth> auth(sel.size());
  for (std::size_t i = 0; i < sel.size(); ++i) {
    if (keyGroupOf(sel[i], scheme) == PQ_PRIMARY_DEPOSIT) {
      auth[i].spendPub = keys.spendPub;
      auth[i].xi = CryptoPQ::deriveSpendSeed(keys.seedMaster);
    } else {
      auto derived = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, sel[i].depositIndex);
      Tools::SecretLock scrubDerived(derived.second.data(), derived.second.size());
      auth[i].spendPub = derived.first;
      auth[i].xi = CryptoPQ::deriveDepositSpendSeed(keys.seedMaster, sel[i].depositIndex);
    }
  }
  return auth;
}

// A growing input selection that respects both caps.
struct Selection {
  std::vector<PqSpendInput> inputs;
  std::set<uint64_t> keys;
  uint64_t sum = 0;
  PqDepositScheme scheme;
  InputCaps caps;

  std::size_t legacyGroups() const {
    return keys.size() - keys.count(kSingleKeyGroup);
  }

  bool canTake(const PqSpendInput& in) const {
    if (inputs.size() >= caps.totalInputs) return false;
    // The key cap bounds legacy key groups (ML-DSA signatures or xi-proofs); the
    // wallet's SINGLE policy is one more group, under its own cap.
    if (!in.single && keys.count(keyGroupOf(in, scheme)) == 0 && legacyGroups() >= caps.keyInputs) {
      return false;
    }
    return sum <= std::numeric_limits<uint64_t>::max() - in.amount;
  }

  bool hasLegacy() const { return legacyGroups() != 0; }
  bool hasSingle() const { return keys.count(kSingleKeyGroup) != 0; }

  void take(const PqSpendInput& in) {
    inputs.push_back(in);
    keys.insert(keyGroupOf(in, scheme));
    sum += in.amount;
  }

  void drop() {
    const PqSpendInput& in = inputs.back();
    sum -= in.amount;
    inputs.pop_back();
    keys.clear();
    for (const auto& kept : inputs) keys.insert(keyGroupOf(kept, scheme));
  }
};

bool sameOutpoint(const PqSpendInput& a, const PqSpendInput& b) {
  return a.prevOutIndex == b.prevOutIndex &&
         std::memcmp(a.prevTxid.data, b.prevTxid.data, sizeof(a.prevTxid.data)) == 0;
}

// Deterministic total order for consolidation: smallest amount first, ties by
// outpoint so two wallets holding the same set build the same transaction.
bool smallestFirst(const PqSpendInput& lhs, const PqSpendInput& rhs) {
  if (lhs.amount != rhs.amount) return lhs.amount < rhs.amount;
  const int hashOrder = std::memcmp(lhs.prevTxid.data, rhs.prevTxid.data,
                                    sizeof(lhs.prevTxid.data));
  if (hashOrder != 0) return hashOrder < 0;
  return lhs.prevOutIndex < rhs.prevOutIndex;
}

std::vector<PqSpendInput> filterBuckets(const std::vector<PqSpendInput>& available,
                                        const std::vector<uint32_t>& sourceBuckets) {
  if (sourceBuckets.empty()) return available;
  std::unordered_set<uint32_t> want(sourceBuckets.begin(), sourceBuckets.end());
  std::vector<PqSpendInput> out;
  for (const auto& si : available) {
    if (want.count(si.depositIndex) != 0) out.push_back(si);
  }
  return out;
}

struct ConsolidationSelection {
  PqConsolidationPlan plan;
  std::vector<PqSpendInput> inputs;
};

ConsolidationSelection selectConsolidationInputs(
    const std::vector<PqSpendInput>& available, const PqConsolidationRequest& req) {
  ConsolidationSelection selection;
  selection.plan.fee = req.explicitFee != 0 ? req.explicitFee
                                            : P::pqTxFeeFloor(P::MINIMUM_FEE, 0);

  // Consolidation merges legacy outputs only: a SINGLE output is already in its
  // final form, and merging it would add an SLH-DSA signature to the plan's fee.
  std::vector<PqSpendInput> sorted;
  for (const auto& si : filterBuckets(available, req.sourceBuckets)) {
    if (!si.single) sorted.push_back(si);
  }
  selection.plan.availableInputs = sorted.size();
  if (sorted.size() < 2) return selection;
  std::sort(sorted.begin(), sorted.end(), smallestFirst);

  const PqSigningContext signing = pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, req.genesisId);
  Selection picked{{}, {}, 0, req.scheme, capsFor(signing)};
  for (const auto& in : sorted) {
    if (picked.inputs.size() >= picked.caps.totalInputs) break;
    if (picked.canTake(in)) picked.take(in);
  }
  // Every merged input raises the total, so the largest batch that fits is also
  // the one that clears the fee if any does.
  if (picked.inputs.size() < 2 || picked.sum <= selection.plan.fee) return selection;

  selection.plan.selectedInputs = picked.inputs.size();
  selection.plan.resultingOutputs = 1;
  selection.plan.amount = picked.sum - selection.plan.fee;
  selection.inputs = std::move(picked.inputs);
  return selection;
}

}  // namespace

PqSendResult buildPqSend(const std::vector<PqSpendInput>& available,
                         const PqWalletKeys& keys,
                         const PqSendRequest& req) {
  if (req.recipients.empty()) {
    throw PqSendError(PqSendErrorCode::NoRecipients, "no recipients");
  }
  if (req.unlockHeight != 0) {
    throw PqSendError(PqSendErrorCode::UnsupportedUnlockHeight,
                      "TX_PQ does not support tx-level unlockHeight; use per-output unlockHeight");
  }
  uint64_t sent = 0;
  for (const auto& r : req.recipients) {
    if (r.amount == 0) {
      throw PqSendError(PqSendErrorCode::ZeroAmount, "zero-amount recipient");
    }
    if (sent + r.amount < sent) {
      throw PqSendError(PqSendErrorCode::TooLarge, "recipient amount overflow");
    }
    sent += r.amount;
  }
  // One output per recipient row plus change: the cap is on the recipient count,
  // not on how the amounts decompose.
  if (req.recipients.size() + 1 > P::MAX_PQ_OUTPUTS_PER_TX) {
    throw PqSendError(PqSendErrorCode::TooLarge,
                      "too many recipients for one PQ transaction; split into smaller transfers");
  }

  // After RECOVERY_ONLY (auth-resilience) the ML-DSA normal path is closed: a
  // legacy output is spent by a TX_PQ_RECOVERY, with one xi-proof per key group
  // instead of signatures. Between the activation and its depth K the legacy
  // path is closed entirely. A SINGLE output is never affected: it is spent with
  // its SLH-DSA key by an ordinary transfer, before, during and after the pause.
  const uint32_t recoveryOnly = req.upgradeHeights.recoveryOnly;
  const bool recovery = recoveryOnly != 0xFFFFFFFFu && req.signingHeight >= recoveryOnly;
  const bool legacyPaused = recovery && static_cast<uint64_t>(req.signingHeight) <
                                            static_cast<uint64_t>(recoveryOnly) + P::PQ_RECOVERY_ACTIVATION_DEPTH;

  // One context for the whole transaction, derived once through the shared
  // consensus helper, so every input of this transaction signs under the same
  // transcript and under the same rule the verifier will apply. txType is fixed
  // once the inputs are chosen: a recovery transaction only if a legacy input is.
  const PqSigningContext baseSigning =
      pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, req.genesisId);
  const bool singleActive = baseSigning.single && baseSigning.groupedAuth && baseSigning.useV2;
  const uint8_t transferType = pqTransferTypeForHeight(req.signingHeight, req.deliveryV2Height);

  // Spec 12.3: in recovery mode every later spend of a legacy output costs a
  // xi-proof, so the wallet pays only SINGLE (address v2) destinations.
  if (recovery && singleActive) {
    for (const auto& r : req.recipients) {
      if (!r.toPolicy) {
        throw PqSendError(PqSendErrorCode::RecoveryMode,
                          "the network is in recovery mode: pay the recipient's v2 (SINGLE) address; "
                          "payments to legacy addresses are refused");
      }
    }
  }
  for (const auto& r : req.recipients) {
    if (r.toPolicy && !singleActive) {
      throw PqSendError(PqSendErrorCode::RecoveryMode,
                        "v2 (SINGLE) addresses cannot be paid before the rescue fork activates");
    }
  }

  // Optional source filter, then deterministic order: largest first, and in
  // recovery mode SINGLE outputs before legacy ones (they need no xi-proof).
  // While the legacy path is paused only SINGLE outputs can be spent.
  std::vector<PqSpendInput> sorted;
  for (const auto& si : filterBuckets(available, req.sourceBuckets)) {
    if (si.single && !singleActive) continue;  // cannot be spent yet
    if (!si.single && legacyPaused) continue;
    sorted.push_back(si);
  }
  std::sort(sorted.begin(), sorted.end(),
            [recovery](const PqSpendInput& a, const PqSpendInput& b) {
              if (recovery && a.single != b.single) return a.single;
              return a.amount > b.amount;
            });
  if (legacyPaused && sorted.empty()) {
    throw PqSendError(PqSendErrorCode::RecoveryMode,
                      "spending is paused: the network entered recovery mode at height " +
                          std::to_string(recoveryOnly) + "; payments resume at height " +
                          std::to_string(static_cast<uint64_t>(recoveryOnly) + P::PQ_RECOVERY_ACTIVATION_DEPTH));
  }
  // Caps follow the strictest form the selection may take.
  PqSigningContext signing = baseSigning;
  signing.txType = recovery && !legacyPaused ? static_cast<uint8_t>(TX_PQ_RECOVERY) : transferType;

  // Flat fee: MINIMUM_FEE plus the tx_extra surcharge. It is exact up front, so
  // coin selection needs no size-measurement fixed point. A recovery payment also
  // pays per xi-proof; it is priced for every key group the wallet could use (at
  // most MAX_XI_PROOFS_PER_TX), which is exact for a single-key wallet. An
  // explicit fee below that floor is raised to it: callers written before
  // recovery mode pass the ordinary minimum, which consensus would refuse.
  // A SINGLE input adds one SLH-DSA signature (the wallet has one policy); it is
  // priced whenever the wallet holds a spendable SINGLE output, which may make
  // the fee a little higher than needed if the selection ends up not using one.
  const uint64_t fee = [&] {
    bool anySingle = false;
    std::set<uint64_t> legacyGroups;
    for (const auto& si : sorted) {
      if (si.single) anySingle = true; else legacyGroups.insert(keyGroupOf(si, req.scheme));
    }
    const uint64_t slh = anySingle ? 1 : 0;
    if (!recovery || legacyPaused) {
      if (slh == 0) return req.explicitFee != 0 ? req.explicitFee : P::pqTxFeeFloor(P::MINIMUM_FEE, req.extra.size());
      return std::max(req.explicitFee, P::pqAuthFeeFloor(P::MINIMUM_FEE, req.extra.size(), 0, slh));
    }
    const uint64_t proofs = std::min<uint64_t>(legacyGroups.size(), P::MAX_XI_PROOFS_PER_TX);
    return std::max(req.explicitFee, P::pqAuthFeeFloor(P::MINIMUM_FEE, req.extra.size(), proofs, slh));
  }();
  if (sent > std::numeric_limits<uint64_t>::max() - fee) {
    throw PqSendError(PqSendErrorCode::TooLarge, "payment plus fee overflow");
  }
  const uint64_t required = sent + fee;

  // Total spendable funds. The selection can only take so many inputs, so
  // distinguish "no funds" from "funds exist but need more inputs than one tx
  // allows" — the latter is not an insufficient balance.
  uint64_t totalAvail = 0;
  for (const auto& si : sorted) {
    if (totalAvail > std::numeric_limits<uint64_t>::max() - si.amount) {
      totalAvail = std::numeric_limits<uint64_t>::max();
      break;
    }
    totalAvail += si.amount;
  }

  Selection selected{{}, {}, 0, req.scheme, capsFor(signing)};
  std::vector<PqSpendInput> skipped;  // candidates the caps refused or the cover did not need
  for (const auto& si : sorted) {
    if (selected.sum >= required) {
      skipped.push_back(si);
      continue;
    }
    if (selected.canTake(si)) {
      selected.take(si);
    } else {
      skipped.push_back(si);
    }
  }
  if (selected.sum < required) {
    if (totalAvail >= required) {
      throw PqSendError(PqSendErrorCode::TooLarge,
        "amount is too large to send in one transaction (it would need more than " +
        std::to_string(selected.caps.totalInputs) +
        " inputs); send a smaller amount, or consolidate your outputs first");
    }
    // `sorted` holds only spendable (unlocked) inputs, so a true shortfall means the
    // unlocked balance is too small — typically coinbase still maturing.
    throw PqSendError(PqSendErrorCode::InsufficientFunds, "insufficient unlocked balance");
  }
  const std::size_t coverCount = selected.inputs.size();

  // Sweep: fold the smallest leftover inputs in, within the bounds documented in
  // PqSender.h. `skipped` is in descending order, so walk it from the back; once
  // one output is over the value budget every later one is too.
  //
  // Only outputs under keys this payment already reveals are swept. Spending an
  // output publishes its key, so sweeping a different deposit's output in would
  // publicly link that deposit to the others, which is exactly what per-deposit
  // keys exist to prevent. For a single-key wallet that is every output.
  //
  // An extra input normally costs ~5.3 KB of key and signature, so only a few are
  // folded in. Under grouped authorization an input under a key the transaction
  // already carries is a ~70-byte key reference, so many more fit.
  if (req.sweepSmallInputs) {
    const std::size_t limit = signing.groupedAuth ? PQ_SWEEP_MAX_EXTRA_KEY_REFERENCES
                                                  : PQ_SWEEP_MAX_EXTRA_INPUTS;
    const uint64_t valueBudget = totalAvail / PQ_SWEEP_VALUE_DIVISOR;
    uint64_t sweptValue = 0;
    std::size_t remaining = skipped.size();
    std::size_t swept = 0;
    for (auto it = skipped.rbegin(); it != skipped.rend() && swept < limit; ++it) {
      if (remaining <= PQ_SWEEP_KEEP_OUTPUTS) break;
      if (it->amount > valueBudget - sweptValue) break;
      if (selected.keys.count(keyGroupOf(*it, req.scheme)) == 0) continue;
      if (!selected.canTake(*it)) continue;
      selected.take(*it);
      sweptValue += it->amount;
      ++swept;
      --remaining;
    }
  }

  // Per-input signing key, by bucket. Keep all copies in one contiguous,
  // page-locked vector and scrub it after the transaction has been signed.
  // PqInputAuth also scrubs individual temporaries and reallocated elements.
  auto authForSelection = [&keys, &req](const std::vector<PqSpendInput>& sel) {
    std::vector<PqInputAuth> auth;
    auth.reserve(sel.size());
    for (const auto& si : sel) {
      auth.emplace_back();
      PqInputAuth& entry = auth.back();
      // An unattributed output is ours but has no deposit; like the primary
      // bucket it is authorized by the wallet's own spend key, never by a
      // per-deposit key derived from the sentinel value.
      if (req.scheme == PqDepositScheme::SingleKeyIndex ||
          si.depositIndex == PQ_PRIMARY_DEPOSIT ||
          si.depositIndex == PQ_UNATTRIBUTED_DEPOSIT) {
        entry.spendPub = keys.spendPub;
        entry.spendSk = keys.spendSk;
      } else {
        auto derived = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, si.depositIndex);
        Tools::SecretLock scrubDerived(derived.second.data(), derived.second.size());
        entry.spendPub = derived.first;
        entry.spendSk = derived.second;
      }
    }
    return auth;
  };

  // Change destination: the caller's choice, else the primary identity (single-address
  // default). In recovery mode change goes to the wallet's own SINGLE policy, so
  // it never needs a xi-proof to be spent again (spec 12.3).
  PqSendOutput changeTmpl = req.hasChangeDest
                                ? req.changeDest
                                : (recovery && singleActive)
                                      ? ownSingleDestination(keys)
                                      : PqSendOutput{keys.viewPub, keys.spendPub, 0, 0, 0};
  if (recovery && singleActive && selected.sum > required && req.hasChangeDest) {
    if (!changeTmpl.toPolicy || changeTmpl.recipientViewPub != keys.viewPub ||
        changeTmpl.recipientPolicyHash != CryptoPQ::singlePolicyHash(keys.seedMaster)) {
      throw PqSendError(PqSendErrorCode::RecoveryMode,
                        "recovery change must use this wallet's own SINGLE policy");
    }
  }

  // Build, shedding swept inputs if the serialized size is over the cap. The
  // covering inputs are never shed: without them the payment cannot be made.
  PqTransactionBuildResult draft;
  for (;;) {
    std::vector<PqSendOutput> outputs(req.recipients.begin(), req.recipients.end());
    const uint64_t change = selected.sum - required;
    if (change > 0) {
      PqSendOutput c = changeTmpl;
      c.amount = change;
      outputs.push_back(c);
    }

    // Every rebuild signs under the SAME context: the loop varies only the input
    // set, so re-deriving the transcript here would let a resized draft be signed
    // under different rules from the one the caller asked for.
    // A recovery transaction only when a legacy input needs a xi-proof; a
    // SINGLE-only payment is an ordinary transfer in any mode.
    const bool useRecovery = recovery && selected.hasLegacy();
    if (!selected.hasSingle()) {
      if (useRecovery) {
        std::vector<PqRecoveryAuth> recoveryAuth = recoveryAuthFor(selected.inputs, keys, req.scheme);
        draft = buildPqRecoveryTransaction(selected.inputs, outputs, recoveryAuth, req.extra, signing);
      } else {
        PqSigningContext transfer = signing;
        transfer.txType = transferType;
        std::vector<PqInputAuth> inputAuth = authForSelection(selected.inputs);
        Tools::SecretLock scrubAuth(inputAuth.data(), inputAuth.size() * sizeof(PqInputAuth));
        draft = buildPqTransactionWithProof(selected.inputs, outputs, inputAuth, 0, req.extra, transfer);
      }
    } else {
      PqSigningContext mixed = signing;
      mixed.txType = useRecovery ? static_cast<uint8_t>(TX_PQ_RECOVERY) : transferType;
      std::vector<PqAnyInputAuth> anyAuth = anyAuthFor(selected.inputs, keys, req.scheme, useRecovery);
      Tools::SecretLock scrubAuth(anyAuth.data(), anyAuth.size() * sizeof(PqAnyInputAuth));
      draft = buildPqAuthorizedTransaction(selected.inputs, outputs, anyAuth, req.extra, mixed);
    }
    if (toBinaryArray(draft.tx).size() <= P::MAX_PQ_TX_SIZE) {
      break;
    }
    // The draft and its rho openings are one owner. Wipe before rebuilding with a
    // smaller input set; no stale rho can survive into the accepted transaction.
    draft.clearWitnesses();
    if (selected.inputs.size() <= coverCount) {
      throw PqSendError(PqSendErrorCode::TooLarge,
                        "transaction exceeds the size limit; split into smaller transfers");
    }
    selected.drop();
  }

  // Payment proofs: output i < recipients.size() belongs to recipient row i; the
  // change output (if any) is last and is intentionally never proven.
  if (draft.outputRhos.size() != draft.tx.outputs.size() ||
      draft.tx.outputs.size() < req.recipients.size()) {
    throw std::runtime_error("buildPqSend: output provenance/opening mismatch");
  }
  const PqPaymentProofTransaction proofTx = makePqPaymentProofTransaction(draft.tx);
  std::vector<PqPaymentProof> proofs;
  proofs.reserve(req.recipients.size());
  for (std::size_t i = 0; i < req.recipients.size(); ++i) {
    const PqSendOutput& requested = req.recipients[i];
    if (draft.tx.outputs[i].amount != requested.amount) {
      throw std::runtime_error("buildPqSend: incomplete recipient proof");
    }
    ResolvedRecipient recipient{
        requested.recipientViewPub,
        requested.recipientSpendPub,
        requested.subaddrIndexT};
    recipient.policy = requested.toPolicy;
    recipient.policyHash = requested.recipientPolicyHash;
    std::vector<PqPaymentProofEntry> entries;
    entries.push_back({static_cast<uint32_t>(i), draft.outputRhos[i]});
    PqPaymentProof proof = makePqPaymentProof(
        req.genesisId, proofTx.txid, recipient, std::move(entries));
    const uint64_t verified = verifyPqPaymentProof(proof, req.genesisId, proofTx, recipient);
    if (verified != requested.amount) {
      throw std::runtime_error("buildPqSend: final payment proof total mismatch");
    }
    proofs.push_back(std::move(proof));
  }

  PqSendResult result;
  result.tx = std::move(draft.tx);
  result.fee = fee;
  result.sent = sent;
  result.change = selected.sum - required;
  result.selected = std::move(selected.inputs);
  result.proofs = std::move(proofs);
  draft.clearWitnesses();
  return result;
}

PqConsolidationPlan planPqConsolidation(
    const std::vector<PqSpendInput>& available, uint64_t explicitFee) {
  PqConsolidationRequest req;
  req.explicitFee = explicitFee;
  return selectConsolidationInputs(available, req).plan;
}

PqConsolidationPlan planPqConsolidation(
    const std::vector<PqSpendInput>& available, const PqConsolidationRequest& req) {
  return selectConsolidationInputs(available, req).plan;
}

PqRescueResult buildPqRescue(const std::vector<PqSpendInput>& available,
                             const PqWalletKeys& keys,
                             const PqRescueRequest& req) {
  if (available.empty()) {
    throw PqSendError(PqSendErrorCode::InsufficientFunds, "nothing to rescue");
  }
  // Take outputs in ledger order until a fifth key group or the input cap. Only
  // legacy outputs need rescuing: a SINGLE output is spent with its own key.
  PqRescueResult r;
  std::vector<uint64_t> groups;
  std::size_t legacyAvailable = 0;
  for (const auto& in : available) {
    if (in.single) continue;
    ++legacyAvailable;  // counted past the input cap, for remainingInputs
    if (r.selected.size() == kMaxRescueInputs) continue;
    const uint64_t g = keyGroupOf(in, req.scheme);
    const bool known = std::find(groups.begin(), groups.end(), g) != groups.end();
    if (!known && groups.size() == P::MAX_XI_PROOFS_PER_TX) continue;
    if (!known) groups.push_back(g);
    r.selected.push_back(in);
  }
  if (r.selected.empty()) {
    throw PqSendError(PqSendErrorCode::InsufficientFunds, "nothing to rescue");
  }
  r.remainingInputs = legacyAvailable - r.selected.size();
  uint64_t total = 0;
  for (const auto& in : r.selected) {
    if (total + in.amount < total) throw std::runtime_error("buildPqRescue: amount overflow");
    total += in.amount;
  }
  // One xi-proof per key group; each proof carries its own fee (consensus floor).
  const uint64_t floor = P::pqRecoveryFeeFloor(P::MINIMUM_FEE, 0, groups.size());
  r.fee = std::max(req.explicitFee, floor);
  if (total <= r.fee) {
    throw PqSendError(PqSendErrorCode::InsufficientFunds, "rescued outputs do not cover the fee");
  }
  r.amount = total - r.fee;

  // Per-input authority: the spend key of the input's bucket and its keygen seed.
  std::vector<PqRecoveryAuth> auth = recoveryAuthFor(r.selected, keys, req.scheme);

  PqSigningContext signing =
      pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, req.genesisId);
  signing.txType = TX_PQ_RECOVERY;
  // Rescued funds go to the wallet's own SINGLE policy once SINGLE is active, so
  // they never need a xi-proof again (the migration destination); before that,
  // to its primary address.
  const bool singleActive = signing.single && signing.groupedAuth && signing.useV2;
  PqSendOutput destination = req.hasDestination
                                 ? req.destination
                                 : singleActive ? ownSingleDestination(keys)
                                                : PqSendOutput{keys.viewPub, keys.spendPub, 0, 0, 0};
  // Once SINGLE is active a rescue never lands on a legacy commitment (spec 12.3):
  // one of the wallet's own legacy addresses (the view key is shared by all of
  // them) means its own SINGLE, and anyone else's legacy address is refused, as an
  // ordinary payment in recovery mode is.
  if (singleActive && !destination.toPolicy) {
    if (destination.recipientViewPub != keys.viewPub) {
      throw PqSendError(PqSendErrorCode::RecoveryMode,
                        "the network is in recovery mode: rescue to the recipient's v2 (SINGLE) "
                        "address; rescues to legacy addresses are refused");
    }
    destination = ownSingleDestination(keys);
  }
  if (destination.toPolicy && !singleActive) {
    throw PqSendError(PqSendErrorCode::RecoveryMode,
                      "v2 (SINGLE) addresses cannot be paid before the rescue fork activates");
  }
  destination.amount = r.amount;
  r.transaction = buildPqRecoveryTransaction(r.selected, {destination}, auth, {}, signing);
  if (toBinaryArray(r.transaction.tx).size() > P::MAX_PQ_TX_SIZE) {
    throw PqSendError(PqSendErrorCode::TooLarge, "rescue transaction exceeds MAX_PQ_TX_SIZE");
  }
  return r;
}

PqConsolidationResult buildPqConsolidation(
    const std::vector<PqSpendInput>& available,
    const PqWalletKeys& keys,
    const PqConsolidationRequest& req) {
  if (req.upgradeHeights.recoveryOnly != 0xFFFFFFFFu && req.signingHeight >= req.upgradeHeights.recoveryOnly) {
    throw PqSendError(PqSendErrorCode::RecoveryMode,
                      "consolidation is unavailable in recovery mode; use rescue to merge outputs");
  }
  ConsolidationSelection selection = selectConsolidationInputs(available, req);
  if (!selection.plan.useful()) {
    throw PqSendError(
        PqSendErrorCode::TooLarge,
        "no useful consolidation batch (fewer than two spendable inputs, or the fee would consume them)");
  }

  PqSendRequest send;
  PqSendOutput destination = req.hasDestination
                                 ? req.destination
                                 : PqSendOutput{keys.viewPub, keys.spendPub, 0, 0, 0};
  destination.amount = selection.plan.amount;
  send.recipients.push_back(destination);
  send.explicitFee = selection.plan.fee;
  send.genesisId = req.genesisId;
  send.signingHeight = req.signingHeight;
  send.deliveryV2Height = req.deliveryV2Height;
  send.upgradeHeights = req.upgradeHeights;
  send.scheme = req.scheme;
  send.sweepSmallInputs = false;  // the plan IS the input set

  // The plan's inputs sum to exactly amount + fee, so the send must take all of
  // them and leave no change.
  PqSendResult transaction = buildPqSend(selection.inputs, keys, send);
  if (transaction.selected.size() != selection.plan.selectedInputs ||
      transaction.tx.outputs.size() != selection.plan.resultingOutputs ||
      transaction.change != 0 || transaction.sent != selection.plan.amount ||
      transaction.fee != selection.plan.fee ||
      transaction.tx.outputs.size() >= transaction.tx.inputs.size()) {
    throw std::runtime_error("buildPqConsolidation: final transaction does not match its plan");
  }
  for (const auto& picked : selection.inputs) {
    const bool present = std::any_of(
        transaction.selected.begin(), transaction.selected.end(),
        [&picked](const PqSpendInput& used) { return sameOutpoint(used, picked); });
    if (!present) {
      throw std::runtime_error("buildPqConsolidation: planned input was not spent");
    }
  }

  return PqConsolidationResult{selection.plan, std::move(transaction)};
}

}  // namespace CryptoNote
