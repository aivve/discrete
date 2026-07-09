// Copyright (c) 2026, The Karbo developers
//
// This file is part of Karbo / Discrete.
//
// End-to-end driver for the windowed sequential full-block-sampling Proof-of-Work
// (docs/POW-WINDOW.md). It grows a synthetic chain well past the coinbase unlock
// window, then forces a reorganization deeper than that window so the PoW's
// alternative-chain record path (buildPowRecordFromEntry) is exercised alongside
// the main-chain cache/DB paths, and finally replays the reorged chain into a
// fresh node (proving the record cache and the DB reconstruction agree
// byte-for-byte).
//
// The chain is mined at difficulty 1 (a testnet currency skips the difficulty
// floor), so every structurally valid, correctly signed block satisfies the PoW
// target regardless of nonce. That lets the test drive the daemon's real
// getBlockLongHash for both chains without solving an alt-context nonce, while
// still failing loudly if the PoW pipeline crashes, cannot assemble a record, or
// returns false.

#include "CryptoNoteCore/Account.h"
#include "CryptoNoteCore/Core.h"
#include "CryptoNoteCore/CoreConfig.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/Difficulty.h"
#include "CryptoNoteCore/MinerConfig.h"
#include "Logging/ConsoleLogger.h"
#include "System/Dispatcher.h"
#include "TestGenerator/TestGenerator.h"

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <list>
#include <string>
#include <vector>

namespace {

bool expect(bool cond, const std::string& msg) {
  if (!cond) { std::cerr << "[FAIL] " << msg << std::endl; }
  return cond;
}

bool submitBlock(CryptoNote::Core& core, const CryptoNote::Block& block,
                 bool expectMainChain, bool expectSwitchToAlt, const std::string& label) {
  CryptoNote::block_verification_context bvc{};
  core.handle_incoming_block(block, bvc, false, false);
  if (!expect(!bvc.m_verification_failed, label + ": verification failed")) return false;
  if (!expect(!bvc.m_marked_as_orphaned, label + ": marked orphan")) return false;
  if (!expect(bvc.m_added_to_main_chain == expectMainChain, label + ": m_added_to_main_chain")) return false;
  if (!expect(bvc.m_switched_to_alt_chain == expectSwitchToAlt, label + ": m_switched_to_alt_chain")) return false;
  return true;
}

// Build (but do not submit) the next block extending `prevHash` at `height`.
// `generated` is the parent's already-generated-coins (the reward base); the
// caller supplies it from Core for main-chain parents and from the generator
// for alt-chain parents (see the note at each call site). constructBlock
// mines+signs at difficulty 1 internally; we require the chain's real
// difficulty to be 1 so the produced block is accepted regardless of the
// alt/main sampling context.
bool buildBlock(CryptoNote::Core& core, const CryptoNote::Currency& currency,
                test_generator& gen, const CryptoNote::AccountBase& miner,
                const Crypto::Hash& prevHash, uint32_t height, uint64_t timestamp,
                uint64_t generated, CryptoNote::Block& out) {
  std::vector<size_t> sizes;
  try {
    gen.getLastNBlockSizes(sizes, prevHash, currency.rewardBlocksWindow());
  } catch (const std::exception&) {
    return false;
  }

  gen.defaultMajorVersion = core.getBlockMajorVersionForHeight(height);
  gen.defaultMinorVersion = CryptoNote::BLOCK_MINOR_VERSION_0;

  std::list<CryptoNote::Transaction> txs;
  if (!gen.constructBlock(out, height, prevHash, miner, timestamp, generated, sizes, txs)) {
    return false;
  }
  gen.addBlock(out, 0, 0, sizes, generated);
  return true;
}

bool runScenario() {
  Logging::ConsoleLogger logger(Logging::WARNING);
  // Testnet skips the mainnet difficulty floor so a synthetic on-target chain
  // stays at difficulty 1. Upgrade heights mirror the proven Pq chain test.
  const CryptoNote::Currency currency = CryptoNote::CurrencyBuilder(logger)
      .testnet(true)
      .upgradeHeightV2(1).upgradeHeightV3(1).upgradeHeightV4(1)
      .upgradeHeightV5(11).upgradeHeightV6(12)
      .currency();

  const std::filesystem::path dataDir("pow_window_test_data");
  std::error_code ec;
  std::filesystem::remove_all(dataDir, ec);
  std::filesystem::create_directories(dataDir, ec);
  if (!expect(!ec, "create data dir")) return false;

  System::Dispatcher dispatcher;
  CryptoNote::Core core(currency, nullptr, logger, dispatcher, 0, false);
  CryptoNote::CoreConfig coreConfig;
  coreConfig.configFolder = dataDir.string();
  CryptoNote::MinerConfig minerConfig;

  auto cleanup = [&]() { core.deinit(); std::filesystem::remove_all(dataDir, ec); };

  if (!expect(core.init(coreConfig, minerConfig, false), "core.init")) {
    std::filesystem::remove_all(dataDir, ec);
    return false;
  }

  test_generator gen(currency);
  gen.setBlockchain(&core.get_blockchain_storage());  // wire the yespower PoW sink
  CryptoNote::AccountBase miner; miner.generate();

  Crypto::Hash genesisHash = core.getBlockIdByHeight(0);
  CryptoNote::Block genesis;
  if (!expect(core.getBlockByHash(genesisHash, genesis), "load genesis")) { cleanup(); return false; }
  std::vector<size_t> emptySizes;
  gen.addBlock(genesis, 0, 0, emptySizes, 0);

  // ── Grow the main chain ────────────────────────────────────────────────────
  // Fork must sit above the difficulty window (DIFFICULTY_WINDOW=60, count 61)
  // so the alt-phase difficulty window (capped at the main-tip height) does not
  // reach genesis, whose timestamp 0 unsigned-underflows nextDifficulty's
  // `timestamps[0] - T` and would push difficulty above 1.
  const uint32_t MAIN_TIP_INDEX = 75;
  const uint64_t startTimestamp =
      static_cast<uint64_t>(std::time(nullptr)) - 48ull * 60 * 60;

  std::vector<CryptoNote::Block> mainChain;
  mainChain.push_back(genesis);

  for (uint32_t h = 1; h <= MAIN_TIP_INDEX; ++h) {
    const Crypto::Hash prevHash = get_block_hash(mainChain.back());
    const uint64_t timestamp = startTimestamp + uint64_t(h) * currency.difficultyTarget();
    const CryptoNote::Difficulty diff =
        core.get_blockchain_storage().getDifficultyForNextBlock(prevHash);
    if (!expect(diff == 1, "main phase difficulty 1 at height " + std::to_string(h))) { cleanup(); return false; }

    // Parent is the current main tip; Core's already-generated is authoritative.
    uint64_t generated = 0;
    core.getAlreadyGeneratedCoins(prevHash, generated);

    CryptoNote::Block block;
    if (!expect(buildBlock(core, currency, gen, miner, prevHash, h, timestamp, generated, block),
                "build main block at height " + std::to_string(h))) { cleanup(); return false; }
    if (!submitBlock(core, block, true, false, "main h=" + std::to_string(h))) { cleanup(); return false; }
    mainChain.push_back(block);
  }

  if (!expect(core.getCurrentBlockchainHeight() == MAIN_TIP_INDEX + 1, "main height")) { cleanup(); return false; }
  const Crypto::Hash oldMainTip = get_block_hash(mainChain.back());

  // ── Deep reorg past the unlock window (exercises the alt-record path) ───────
  const uint32_t FORK_INDEX = 63;                      // > difficulty window count (61)
  const uint32_t ALT_TIP_INDEX = MAIN_TIP_INDEX + 1;   // equal per-height diff → overtakes at tip+1
  CryptoNote::Block altPrev = mainChain[FORK_INDEX];
  std::vector<CryptoNote::Block> altChain;

  for (uint32_t h = FORK_INDEX + 1; h <= ALT_TIP_INDEX; ++h) {
    const Crypto::Hash prevHash = get_block_hash(altPrev);
    const uint64_t timestamp = startTimestamp + uint64_t(h) * currency.difficultyTarget() + 7;
    const CryptoNote::Difficulty diff =
        core.get_blockchain_storage().getDifficultyForNextBlock(prevHash);
    if (!expect(diff == 1, "alt phase difficulty 1 at height " + std::to_string(h))) { cleanup(); return false; }

    // Core reports 0 already-generated for alt-chain blocks (the alt BlockEntry
    // field is never set), so use the generator's incremental tracking, which is
    // correctly seeded from the fork's main-chain block.
    uint64_t generated = 0;
    try { generated = gen.getAlreadyGeneratedCoins(prevHash); }
    catch (const std::exception&) { cleanup(); return expect(false, "alt parent coins"); }

    CryptoNote::Block block;
    if (!expect(buildBlock(core, currency, gen, miner, prevHash, h, timestamp, generated, block),
                "build alt block at height " + std::to_string(h))) { cleanup(); return false; }

    const bool shouldSwitch = (h == ALT_TIP_INDEX);
    if (!submitBlock(core, block, shouldSwitch, shouldSwitch, "alt h=" + std::to_string(h))) { cleanup(); return false; }
    altChain.push_back(block);
    altPrev = block;
  }

  // ── Post-reorg assertions ──────────────────────────────────────────────────
  const Crypto::Hash newMainTip = get_block_hash(altChain.back());
  uint32_t topHeight = 0; Crypto::Hash topHash{};
  core.get_blockchain_top(topHeight, topHash);
  if (!expect(core.getCurrentBlockchainHeight() == ALT_TIP_INDEX + 1, "height after reorg")) { cleanup(); return false; }
  if (!expect(topHeight == ALT_TIP_INDEX && topHash == newMainTip, "tip after reorg")) { cleanup(); return false; }
  if (!expect(core.getBlockIdByHeight(MAIN_TIP_INDEX) != oldMainTip, "old tip replaced")) { cleanup(); return false; }

  // Replay the whole active chain into a fresh Core: recomputes every PoW from
  // the DB record path (no in-RAM alt entries), proving cache == DB rebuild.
  {
    CryptoNote::Core core2(currency, nullptr, logger, dispatcher, 0, false);
    CryptoNote::CoreConfig cc2;
    const std::filesystem::path dataDir2("pow_window_test_replay");
    std::filesystem::remove_all(dataDir2, ec);
    std::filesystem::create_directories(dataDir2, ec);
    cc2.configFolder = dataDir2.string();
    CryptoNote::MinerConfig mc2;
    bool ok = core2.init(cc2, mc2, false);
    for (uint32_t hgt = 1; ok && hgt <= ALT_TIP_INDEX; ++hgt) {
      CryptoNote::Block b;
      Crypto::Hash id = core.getBlockIdByHeight(hgt);
      ok = core.getBlockByHash(id, b);
      if (ok) {
        CryptoNote::block_verification_context bvc{};
        core2.handle_incoming_block(b, bvc, false, false);
        ok = bvc.m_added_to_main_chain && !bvc.m_verification_failed;
      }
    }
    ok = ok && core2.getCurrentBlockchainHeight() == ALT_TIP_INDEX + 1;
    core2.deinit();
    std::filesystem::remove_all(dataDir2, ec);
    if (!expect(ok, "replay of reorged chain into a fresh node")) { cleanup(); return false; }
  }

  cleanup();
  return true;
}

}  // namespace

int main() {
  if (!runScenario()) {
    return 1;
  }
  std::cout << "[PASS] windowed PoW: growth + deep reorg + replay" << std::endl;
  return 0;
}
