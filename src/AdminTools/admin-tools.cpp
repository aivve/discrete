// Copyright (c) 2021, The Talleo developers
// Copyright (c) 2021 - 2026, The Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo. If not, see <http://www.gnu.org/licenses/>.

#ifdef WIN32
#include <windows.h>
#endif

#include <boost/program_options.hpp>
#include <fstream>
#include <string>
#include <vector>

#include "Common/CommandLine.h"
#include "Common/ColouredMsg.h"
#include "Common/StringTools.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/GenesisTreasuryReserve.h"
#include "Checkpoints/Checkpoints.h"
#include "PqAddress.h"
#include "PqCheckpointKey.h"
#include "crypto_pq/PqSeed.h"
#include "crypto/crypto-util.h"
#include "Logging/LoggerManager.h"
#include "Logging/LoggerRef.h"
#include "Mnemonics/electrum-words.h"
#include "CryptoNoteConfig.h"
#include "version.h"

#undef ERROR

using namespace CryptoNote;
using namespace Logging;

namespace po = boost::program_options;

namespace command_line
{
  const command_line::arg_descriptor<std::string> arg_file = {"file", "Specify the file name prefix to save generated keys to. "
    "Defaults to \"treasury-reserve-accounts\"."};
  const command_line::arg_descriptor<int> arg_treasury_reserve = {"treasury-reserve-accounts",
    "Generate N independent PQ accounts for the genesis Treasury Reserve: writes <file>.txt "
    "(mnemonics/secrets) and <file>.inc (GenesisTreasuryReserveKeys.inc with the public keys)", 0};
  const command_line::arg_descriptor<bool> arg_checkpoint_key = {"checkpoint-key",
    "Print the ML-DSA-44 DNS checkpoint signing public key ('dcpk1...') derived from a "
    "mnemonic read from stdin. Paste the result into DNS_CHECKPOINT_SIGNERS.", false};
  const command_line::arg_descriptor<uint32_t> arg_sign_checkpoint = {"sign-checkpoint",
    "Sign a checkpoint at the given HEIGHT (requires --block-hash). Reads the maintainer "
    "mnemonic from stdin and prints the DNS TXT record to publish.", 0};
  const command_line::arg_descriptor<std::string> arg_block_hash = {"block-hash",
    "Block hash (64 hex chars) to pin, used with --sign-checkpoint.", ""};
  const command_line::arg_descriptor<std::string> arg_verify_checkpoint = {"verify-checkpoint",
    "Verify a published DNS checkpoint record end-to-end, exactly as a node would. "
    "Pass the full \"<height>:<hash>:<sig>\" record; supply the signer with "
    "--checkpoint-signer (a dcpk1... key), else the baked-in DNS_CHECKPOINT_SIGNERS are used.", ""};
  const command_line::arg_descriptor<std::string> arg_checkpoint_signer = {"checkpoint-signer",
    "A dcpk1... checkpoint key to verify --verify-checkpoint against (repeatable is not "
    "needed for a single signer).", ""};
}

// Read the maintainer's 25-word mnemonic from stdin and recover the 32-byte PQ
// master seed. Kept off the command line on purpose: an argv mnemonic leaks into
// shell history and the process table.
static bool readSeedFromMnemonic(CryptoPQ::SeedMaster& seed) {
    std::cout << "Enter the maintainer wallet mnemonic (25 words): " << std::flush;
    std::string mnemonic;
    if (!std::getline(std::cin, mnemonic) || mnemonic.empty()) {
        std::cerr << WarningMsg("No mnemonic supplied.") << std::endl;
        return false;
    }

    Crypto::SecretKey seedKey;
    std::string lang;
    if (!Crypto::ElectrumWords::words_to_bytes(mnemonic, seedKey, lang)) {
        std::cerr << WarningMsg("Mnemonic is not a valid Electrum-style seed phrase.") << std::endl;
        return false;
    }
    std::memcpy(seed.data(), seedKey.data, seed.size());
    return true;
}

// Print the checkpoint signing public key to bake into DNS_CHECKPOINT_SIGNERS.
bool print_checkpoint_key() {
    CryptoPQ::SeedMaster seed{};
    if (!readSeedFromMnemonic(seed)) return false;

    auto keys = CryptoPQ::deriveCheckpointKeys(seed);
    const std::string encoded = CryptoNote::encodeCheckpointKey(keys.first);

    std::cout << SuccessMsg("\nDNS checkpoint signing key (ML-DSA-44):\n");
    std::cout << "  " << encoded << "\n\n";
    std::cout << "Add this to DNS_CHECKPOINT_SIGNERS in src/CryptoNoteConfig.h and rebuild.\n";
    std::cout << "The matching secret is recoverable from this mnemonic alone — there is no\n";
    std::cout << "separate key file to back up.\n";
    return true;
}

// Sign one checkpoint and print the ready-to-publish DNS TXT record.
bool sign_checkpoint(const po::variables_map& vm, Currency& currency) {
    const uint32_t height = command_line::get_arg(vm, command_line::arg_sign_checkpoint);
    const std::string blockHash = command_line::get_arg(vm, command_line::arg_block_hash);

    if (blockHash.size() != 64) {
        std::cerr << WarningMsg("--block-hash must be exactly 64 hex characters.") << std::endl;
        return false;
    }
    Crypto::Hash parsed;
    if (!Common::podFromHex(blockHash, parsed)) {
        std::cerr << WarningMsg("--block-hash is not valid hex.") << std::endl;
        return false;
    }
    // Normalise to the lowercase form the daemon compares against, so a
    // hash pasted in uppercase still verifies.
    const std::string hashHex = Common::podToHex(parsed);

    CryptoPQ::SeedMaster seed{};
    if (!readSeedFromMnemonic(seed)) return false;

    auto keys = CryptoPQ::deriveCheckpointKeys(seed);
    const std::string genesisHex = Common::podToHex(currency.genesisBlockHash());
    const std::string heightStr = std::to_string(height);

    const std::string payload =
        CryptoNote::checkpointSignedPayload(genesisHex, heightStr, hashHex);
    const std::string signature = CryptoNote::signCheckpoint(payload, keys.second);
    const std::string record = heightStr + ":" + hashHex + ":" + signature;

    // A TXT record's RDATA is a series of <=255-byte character-strings, each
    // with a length prefix; the wire size is what DNS providers limit.
    const size_t chunks = (record.size() + 254) / 255;
    const size_t wireBytes = record.size() + chunks;

    std::cout << SuccessMsg("\nDNS TXT record for " +
                            std::string(CryptoNote::DNS_CHECKPOINTS_HOST) + ":\n");
    std::cout << record << "\n\n";
    std::cout << "  signer:  " << CryptoNote::encodeCheckpointKey(keys.first) << "\n";
    std::cout << "  genesis: " << genesisHex << "\n";
    std::cout << "  size:    " << record.size() << " chars, " << wireBytes
              << " wire bytes (DNS limit 4096)\n";

    if (wireBytes >= 4096) {
        std::cerr << WarningMsg("\nRecord exceeds the 4096-byte DNS limit — do not publish.")
                  << std::endl;
        return false;
    }
    return true;
}

// Generate N independent PQ accounts for the genesis Treasury Reserve. Each account
// is a fresh CSPRNG master seed; its Electrum mnemonic is the recovery secret
// (load in simplewallet to recover). Public keys go into a committed
// GenesisTreasuryReserveKeys.inc; secrets go to a separate (gitignored) file.
bool generate_treasury_reserve_accounts(const po::variables_map& vm, Currency& currency) {
    int count = command_line::get_arg(vm, command_line::arg_treasury_reserve);
    std::string filePrefix = command_line::get_arg(vm, command_line::arg_file);
    if (filePrefix.empty()) filePrefix = "treasury-reserve-accounts";

    std::ofstream secrets(filePrefix + ".txt", std::ofstream::out | std::ofstream::trunc);
    if (!secrets) {
        std::cerr << WarningMsg("Cannot open secrets file " + filePrefix + ".txt") << std::endl;
        return false;
    }
    secrets << "# Discrete genesis Treasury Reserve recipient accounts — SECRET, keep offline.\n";
    secrets << "# " << count << " independent accounts. Load the mnemonic in simplewallet to recover.\n\n";

    std::vector<std::string> viewHex, spendHex;
    for (int i = 0; i < count; ++i) {
        // Generate a fresh 32-byte PQ master seed (same derivation path as the wallet).
        CryptoPQ::SeedMaster seed{};
        secure_random_bytes(seed.data(), seed.size());

        // Mnemonic = Electrum words of the raw seed bytes (same as simplewallet getSeed).
        std::string mnemonic, lang = "English";
        Crypto::SecretKey seedKey;
        std::memcpy(seedKey.data, seed.data(), sizeof(seedKey.data));
        Crypto::ElectrumWords::bytes_to_words(seedKey, mnemonic, lang);

        auto view  = CryptoPQ::deriveViewKeys(seed);
        auto spend = CryptoPQ::deriveSpendKeys(seed);

        CryptoNote::PqAddress addr =
            CryptoNote::makePqAddress(currency.publicAddressBase58Prefix(), view.first, spend.first);
        std::string pqAddr = CryptoNote::encodePqAddress(addr, CryptoNote::pqBech32Hrp(currency.isTestnet()));

        std::string vh = Common::toHex(view.first.data(),  view.first.size());
        std::string sh = Common::toHex(spend.first.data(), spend.first.size());
        viewHex.push_back(vh);
        spendHex.push_back(sh);

        secrets << "## Batch " << i << "\n";
        secrets << "mnemonic:      " << mnemonic << "\n";
        secrets << "pq_address:    " << pqAddr << "\n";
        secrets << "view_pub_hex:  " << vh << "\n";
        secrets << "spend_pub_hex: " << sh << "\n\n";
    }
    secrets.close();

    std::ofstream inc(filePrefix + ".inc", std::ofstream::out | std::ofstream::trunc);
    if (!inc) {
        std::cerr << WarningMsg("Cannot open include file " + filePrefix + ".inc") << std::endl;
        return false;
    }
    inc << "// AUTO-GENERATED by `admin-tools --treasury-reserve-accounts` — DO NOT EDIT BY HAND.\n";
    inc << "//\n";
    inc << "// Recipient PUBLIC keys for the genesis Treasury Reserve, one entry per batch.\n";
    inc << "// The matching mnemonics/secrets are NOT in the repo — see https://docs.discrete.cash/#/consensus/genesis.\n\n";
    inc << "static const char* const kGenesisTreasuryReserveViewPubHex[CryptoNote::GENESIS_TREASURY_RESERVE_BATCHES] = {\n";
    for (const auto& h : viewHex) inc << "  \"" << h << "\",\n";
    inc << "};\n\n";
    inc << "static const char* const kGenesisTreasuryReserveSpendPubHex[CryptoNote::GENESIS_TREASURY_RESERVE_BATCHES] = {\n";
    for (const auto& h : spendHex) inc << "  \"" << h << "\",\n";
    inc << "};\n";
    inc.close();

    std::cout << SuccessMsg("\nGenerated " + std::to_string(count) + " Treasury Reserve accounts.\n");
    std::cout << "  secrets: " << filePrefix << ".txt  (KEEP OFFLINE, do not commit)\n";
    std::cout << "  keys:    " << filePrefix << ".inc  (copy to src/CryptoNoteCore/GenesisTreasuryReserveKeys.inc)\n";
    return true;
}

// Verify a published record with the daemon's own code path, so a "valid" here
// means the node will accept it — no reimplementation to drift out of sync.
bool verify_checkpoint(const po::variables_map& vm, Currency& currency) {
    const std::string record = command_line::get_arg(vm, command_line::arg_verify_checkpoint);
    const std::string signerArg = command_line::get_arg(vm, command_line::arg_checkpoint_signer);

    // Collect the signer key(s): an explicit --checkpoint-signer overrides the
    // baked-in list (handy before the config is provisioned).
    std::vector<CryptoPQ::Dsa44PublicKey> signers;
    if (!signerArg.empty()) {
        CryptoPQ::Dsa44PublicKey key{};
        if (!CryptoNote::decodeCheckpointKey(signerArg, key)) {
            std::cerr << WarningMsg("--checkpoint-signer is not a valid dcpk1... key.") << std::endl;
            return false;
        }
        signers.push_back(key);
    } else {
        for (size_t i = 0; i < CryptoNote::DNS_CHECKPOINT_SIGNERS_COUNT; ++i) {
            CryptoPQ::Dsa44PublicKey key{};
            if (CryptoNote::decodeCheckpointKey(CryptoNote::DNS_CHECKPOINT_SIGNERS[i], key)) {
                signers.push_back(key);
            }
        }
        if (signers.empty()) {
            std::cerr << WarningMsg("No signer given and DNS_CHECKPOINT_SIGNERS is empty; "
                                    "pass --checkpoint-signer <dcpk1...>.") << std::endl;
            return false;
        }
    }

    const size_t chunks = (record.size() + 254) / 255;
    const size_t wireBytes = record.size() + chunks;

    uint32_t height = 0;
    std::string hashStr, why;
    const auto status = CryptoNote::Checkpoints::verify_signed_dns_record(
        record, signers, currency.genesisBlockHash(), height, hashStr, why);

    std::cout << "  genesis: " << Common::podToHex(currency.genesisBlockHash()) << "\n";
    std::cout << "  size:    " << record.size() << " chars, " << wireBytes << " wire bytes\n";

    switch (status) {
      case CryptoNote::Checkpoints::DnsRecordStatus::Accepted:
        std::cout << SuccessMsg("  VALID — a node would accept this checkpoint: height "
                                + std::to_string(height) + " -> " + hashStr + "\n");
        return true;
      case CryptoNote::Checkpoints::DnsRecordStatus::Malformed:
        std::cerr << WarningMsg("  MALFORMED (" + why + ")") << std::endl;
        return false;
      case CryptoNote::Checkpoints::DnsRecordStatus::BadSignature:
        std::cerr << WarningMsg("  BAD SIGNATURE (" + why + ") — wrong signer, wrong genesis, "
                                "or the record was altered.") << std::endl;
        return false;
    }
    return false;
}

int main(int argc, char** argv) {
    LoggerManager logManager;
    LoggerRef logger(logManager, "admin-tools");

    CurrencyBuilder builder(logManager);
    Currency currency = builder.currency();

    std::string coinName(CryptoNote::CRYPTONOTE_NAME);
    std::cout << InformationMsg(coinName + " admin tools v. " + std::string(PROJECT_VERSION)) << std::endl;

    try {
        po::options_description desc_cmd_only("Available command line options");

        command_line::add_arg(desc_cmd_only, command_line::arg_file);
        command_line::add_arg(desc_cmd_only, command_line::arg_treasury_reserve);
        command_line::add_arg(desc_cmd_only, command_line::arg_checkpoint_key);
        command_line::add_arg(desc_cmd_only, command_line::arg_sign_checkpoint);
        command_line::add_arg(desc_cmd_only, command_line::arg_block_hash);
        command_line::add_arg(desc_cmd_only, command_line::arg_verify_checkpoint);
        command_line::add_arg(desc_cmd_only, command_line::arg_checkpoint_signer);
        command_line::add_arg(desc_cmd_only, command_line::arg_help);

        bool r = command_line::handle_error_helper(desc_cmd_only, [&]()
        {
            po::variables_map vm;
            po::store(po::parse_command_line(argc, argv, desc_cmd_only), vm);

            if (command_line::get_arg(vm, command_line::arg_treasury_reserve) > 0) {
                return generate_treasury_reserve_accounts(vm, currency);
            }

            if (command_line::get_arg(vm, command_line::arg_checkpoint_key)) {
                return print_checkpoint_key();
            }

            if (command_line::get_arg(vm, command_line::arg_sign_checkpoint) > 0) {
                return sign_checkpoint(vm, currency);
            }

            if (!command_line::get_arg(vm, command_line::arg_verify_checkpoint).empty()) {
                return verify_checkpoint(vm, currency);
            }

            std::cout << desc_cmd_only << std::endl;
            return true;
        });

        if (!r)
            return 1;
    } catch (const std::exception& e) {
        logger(Logging::ERROR, BRIGHT_RED) << "Exception: " << e.what();
        return 1;
    }
    return 0;
}
