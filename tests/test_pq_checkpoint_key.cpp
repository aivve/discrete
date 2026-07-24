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

#include <gtest/gtest.h>

#include <string>

#include "PqCheckpointKey.h"
#include "crypto_pq/PqSeed.h"

using namespace CryptoNote;

namespace {

// A fixed seed so every assertion below is deterministic.
CryptoPQ::SeedMaster testSeed() {
  CryptoPQ::SeedMaster s{};
  for (size_t i = 0; i < s.size(); ++i) {
    s[i] = static_cast<uint8_t>(i * 7 + 1);
  }
  return s;
}

const char* kGenesisHex =
    "ffeb0c03e39b1a2c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081920304";
const char* kBlockHex =
    "3bd8f95a3c2a7702fd0e133eb4e204e5e0385f432def5e38ee3581689a62a0f6";

// The DNS wire form of a TXT record: the content is split into character-strings
// of at most 255 bytes, each carrying a one-byte length prefix.
size_t dnsWireBytes(size_t contentLen) {
  const size_t chunks = (contentLen + 254) / 255;
  return contentLen + chunks;
}

}  // namespace

// The checkpoint key is derived from the wallet's master seed, so the same
// mnemonic always recovers it. Deriving twice must give the same key.
TEST(PqCheckpointKey, DerivationIsDeterministic) {
  auto a = CryptoPQ::deriveCheckpointKeys(testSeed());
  auto b = CryptoPQ::deriveCheckpointKeys(testSeed());
  EXPECT_EQ(a.first, b.first);
  EXPECT_EQ(a.second, b.second);
}

// The checkpoint branch must be independent of the spend branch: a leak of one
// must not expose the other, and they are different algorithms besides.
TEST(PqCheckpointKey, CheckpointSeedDiffersFromSpendSeed) {
  const auto seed = testSeed();
  const auto cpSeed = CryptoPQ::deriveCheckpointSeed(seed);
  const auto spendSeed = CryptoPQ::deriveSpendSeed(seed);
  EXPECT_NE(std::vector<uint8_t>(cpSeed.begin(), cpSeed.end()),
            std::vector<uint8_t>(spendSeed.begin(), spendSeed.end()));
}

TEST(PqCheckpointKey, EncodeDecodeRoundTrip) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string encoded = encodeCheckpointKey(keys.first);

  EXPECT_EQ(encoded.compare(0, 5, "dcpk1"), 0) << "unexpected HRP: " << encoded.substr(0, 8);

  CryptoPQ::Dsa44PublicKey decoded{};
  ASSERT_TRUE(decodeCheckpointKey(encoded, decoded));
  EXPECT_EQ(decoded, keys.first);
}

// A mistyped key baked into DNS_CHECKPOINT_SIGNERS must fail loudly rather than
// silently rejecting every checkpoint record.
TEST(PqCheckpointKey, RejectsCorruptedKeyString) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  std::string encoded = encodeCheckpointKey(keys.first);

  // Flip one character in the middle of the payload.
  const size_t pos = encoded.size() / 2;
  encoded[pos] = (encoded[pos] == 'q') ? 'p' : 'q';

  CryptoPQ::Dsa44PublicKey decoded{};
  EXPECT_FALSE(decodeCheckpointKey(encoded, decoded));
}

TEST(PqCheckpointKey, RejectsWrongHrp) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string encoded = encodeCheckpointKey(keys.first);
  CryptoPQ::Dsa44PublicKey decoded{};
  // A Discrete address HRP must not decode as a checkpoint key.
  EXPECT_FALSE(decodeCheckpointKey("disc1" + encoded.substr(5), decoded));
}

TEST(PqCheckpointKey, SignAndVerify) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string payload = checkpointSignedPayload(kGenesisHex, "1", kBlockHex);

  const std::string sig = signCheckpoint(payload, keys.second);
  EXPECT_TRUE(verifyCheckpoint(payload, keys.first, sig));
}

TEST(PqCheckpointKey, RejectsTamperedPayload) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string payload = checkpointSignedPayload(kGenesisHex, "1", kBlockHex);
  const std::string sig = signCheckpoint(payload, keys.second);

  // Same signature, different height — the classic checkpoint forgery attempt.
  const std::string other = checkpointSignedPayload(kGenesisHex, "2", kBlockHex);
  EXPECT_FALSE(verifyCheckpoint(other, keys.first, sig));

  // Same signature, different block hash.
  const std::string otherHash = checkpointSignedPayload(
      kGenesisHex, "1",
      "0000000000000000000000000000000000000000000000000000000000000000");
  EXPECT_FALSE(verifyCheckpoint(otherHash, keys.first, sig));
}

// The payload is genesis-bound, so a signature published for one chain is
// worthless on another chain that trusts the same maintainer key.
TEST(PqCheckpointKey, RejectsForeignGenesis) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string payload = checkpointSignedPayload(kGenesisHex, "1", kBlockHex);
  const std::string sig = signCheckpoint(payload, keys.second);

  const std::string foreign = checkpointSignedPayload(
      "1111111111111111111111111111111111111111111111111111111111111111",
      "1", kBlockHex);
  EXPECT_FALSE(verifyCheckpoint(foreign, keys.first, sig));
}

TEST(PqCheckpointKey, RejectsWrongSigner) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  CryptoPQ::SeedMaster otherSeed{};
  otherSeed.fill(0x5a);
  auto other = CryptoPQ::deriveCheckpointKeys(otherSeed);

  const std::string payload = checkpointSignedPayload(kGenesisHex, "1", kBlockHex);
  const std::string sig = signCheckpoint(payload, keys.second);

  EXPECT_FALSE(verifyCheckpoint(payload, other.first, sig));
}

TEST(PqCheckpointKey, RejectsMalformedSignature) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string payload = checkpointSignedPayload(kGenesisHex, "1", kBlockHex);

  EXPECT_FALSE(verifyCheckpoint(payload, keys.first, ""));
  EXPECT_FALSE(verifyCheckpoint(payload, keys.first, "not-base58!!"));
  // Valid base58 but the wrong length for an ML-DSA-44 signature.
  EXPECT_FALSE(verifyCheckpoint(payload, keys.first, "SigV1abcdef"));
}

// THE point of the whole ML-DSA-44 exercise: the assembled DNS TXT record must
// fit one record under the 4096 wire-format-byte limit. An ML-DSA-65 signature
// (3309 B) does not — it lands around 4647 wire bytes.
TEST(PqCheckpointKey, RecordFitsSingleDnsTxtRecord) {
  auto keys = CryptoPQ::deriveCheckpointKeys(testSeed());
  const std::string heightStr = "1000000";  // a wide, realistic height
  const std::string payload = checkpointSignedPayload(kGenesisHex, heightStr, kBlockHex);
  const std::string sig = signCheckpoint(payload, keys.second);

  // The published record is "<height>:<hash>:<signature>".
  const std::string record = heightStr + ":" + kBlockHex + ":" + sig;
  const size_t wire = dnsWireBytes(record.size());

  EXPECT_LT(wire, 4096u) << "record content " << record.size()
                         << " B -> " << wire << " wire B, exceeds the DNS limit";

  // Guard the headroom too, so a future encoding change that silently inflates
  // the record trips here instead of at publish time.
  EXPECT_LT(record.size(), 3600u) << "record grew unexpectedly: " << record.size();
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
