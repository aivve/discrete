// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Regression tests for wire-supplied container counts. A peer controls the
// element count of every vector/map in a transaction or block, and that count
// used to size the container before a single element was read — so a blob of a
// few dozen bytes could ask a node to allocate gigabytes. These tests pin the
// bound: a count must be backed by real input, and a count that does not fit
// size_t is rejected rather than truncated.

#include "gtest/gtest.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <new>
#include <limits>
#include <string>
#include <vector>

#include "CryptoNote.h"
#include "CryptoNoteConfig.h"
#include "PqTxType.h"
#include "CryptoNoteCore/CryptoNoteSerialization.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "Common/MemoryInputStream.h"
#include "Common/StringOutputStream.h"
#include "Common/VectorOutputStream.h"
#include "Serialization/BinaryInputStreamSerializer.h"
#include "Serialization/BinaryOutputStreamSerializer.h"
#include "Serialization/SerializationOverloads.h"

using namespace CryptoNote;

namespace {

// Little-endian base-128 varint, the encoding every container count uses.
void appendVarint(std::vector<uint8_t>& out, uint64_t value) {
  while (value >= 0x80) {
    out.push_back(static_cast<uint8_t>((value & 0x7F) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<uint8_t>(value));
}

// std::vector has no member serialize(), and the free overload lives in
// namespace CryptoNote, so call it explicitly rather than through operator().
template <typename T>
bool tryDeserializeVector(const std::vector<uint8_t>& blob, std::vector<T>& out) {
  try {
    Common::MemoryInputStream stream(blob.data(), blob.size());
    BinaryInputStreamSerializer serializer(stream);
    return CryptoNote::serialize(out, "arr", serializer);
  } catch (const std::exception&) {
    return false;
  }
}

template <typename T>
std::vector<uint8_t> serializeVector(std::vector<T>& in) {
  std::string out;
  Common::StringOutputStream stream(out);
  BinaryOutputStreamSerializer serializer(stream);
  CryptoNote::serialize(in, "arr", serializer);
  return std::vector<uint8_t>(out.begin(), out.end());
}


// A vector allocator that records the largest single request it is asked for and
// refuses anything wild. It makes the "does the parser size the container from
// the declared count?" question directly observable instead of inferring it from
// timing: a parser that pre-sizes asks for count * sizeof(T) up front, a parser
// that grows with the input never asks for more than it has decoded.
std::size_t g_peakRequestBytes = 0;
constexpr std::size_t kAllocatorRefusalBytes = 64u << 20;

template <typename T>
struct TrackingAllocator {
  using value_type = T;

  TrackingAllocator() = default;
  template <typename U> TrackingAllocator(const TrackingAllocator<U>&) {}

  T* allocate(std::size_t n) {
    const std::size_t bytes = n * sizeof(T);
    g_peakRequestBytes = std::max(g_peakRequestBytes, bytes);
    if (bytes > kAllocatorRefusalBytes) {
      throw std::bad_alloc();
    }
    return static_cast<T*>(::operator new(bytes));
  }

  void deallocate(T* p, std::size_t) { ::operator delete(p); }

  template <typename U> bool operator==(const TrackingAllocator<U>&) const { return true; }
  template <typename U> bool operator!=(const TrackingAllocator<U>&) const { return false; }
};

using TrackedHashes = std::vector<Crypto::Hash, TrackingAllocator<Crypto::Hash>>;

bool tryDeserializeTracked(const std::vector<uint8_t>& blob, TrackedHashes& out) {
  try {
    Common::MemoryInputStream stream(blob.data(), blob.size());
    BinaryInputStreamSerializer serializer(stream);
    return CryptoNote::serializeContainer(out, "arr", serializer);
  } catch (const std::exception&) {
    return false;
  }
}

}  // namespace

// --- Raw container counts --------------------------------------------------

TEST(SerializationBounds, HugeCountIsNotPreAllocated) {
  // 6 bytes claiming 2^40 32-byte hashes: 32 TiB if the count were believed.
  std::vector<uint8_t> blob;
  appendVarint(blob, uint64_t(1) << 40);
  blob.insert(blob.end(), 4, 0x00);

  g_peakRequestBytes = 0;
  TrackedHashes hashes;
  EXPECT_FALSE(tryDeserializeTracked(blob, hashes));
  EXPECT_LT(g_peakRequestBytes, std::size_t(1) << 20)
      << "the declared element count was allocated before any element was read";
  EXPECT_TRUE(hashes.empty());
}

TEST(SerializationBounds, HugeVectorCountIsRejectedWithoutAllocating) {
  std::vector<uint8_t> blob;
  appendVarint(blob, uint64_t(1) << 60);
  blob.insert(blob.end(), 4, 0x00);

  std::vector<Crypto::Hash> hashes;
  const auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(tryDeserializeVector(blob, hashes));
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
  EXPECT_TRUE(hashes.empty());
}

TEST(SerializationBounds, CountBeyondSizeTypeIsRejected) {
  std::vector<uint8_t> blob;
  appendVarint(blob, std::numeric_limits<uint64_t>::max());
  blob.insert(blob.end(), 4, 0x00);

  std::vector<Crypto::Hash> hashes;
  EXPECT_FALSE(tryDeserializeVector(blob, hashes));
}

TEST(SerializationBounds, CountJustBeyondAvailableBytesIsRejected) {
  // Declares one more element than the blob can supply.
  std::vector<uint8_t> blob;
  appendVarint(blob, 3);
  for (int i = 0; i < 2; ++i) {
    blob.insert(blob.end(), sizeof(Crypto::Hash), static_cast<uint8_t>(i));
  }

  std::vector<Crypto::Hash> hashes;
  EXPECT_FALSE(tryDeserializeVector(blob, hashes));
}

TEST(SerializationBounds, HonestCountStillFillsTheContainer) {
  // Same tracked container, an honest count: the elements must all arrive, so
  // the bound is a pre-allocation cap and not a size limit.
  TrackedHashes original(2000);
  for (std::size_t i = 0; i < original.size(); ++i) {
    for (std::size_t j = 0; j < sizeof(Crypto::Hash); ++j) {
      original[i].data[j] = static_cast<uint8_t>(i + j);
    }
  }
  std::string out;
  Common::StringOutputStream stream(out);
  BinaryOutputStreamSerializer writer(stream);
  ASSERT_TRUE(CryptoNote::serializeContainer(original, "arr", writer));

  TrackedHashes restored;
  ASSERT_TRUE(tryDeserializeTracked(std::vector<uint8_t>(out.begin(), out.end()), restored));
  ASSERT_EQ(original.size(), restored.size());
  EXPECT_EQ(0, std::memcmp(original.back().data, restored.back().data, sizeof(Crypto::Hash)));
}

TEST(SerializationBounds, WellFormedVectorStillRoundTrips) {
  std::vector<Crypto::Hash> original(3);
  for (size_t i = 0; i < original.size(); ++i) {
    for (size_t j = 0; j < sizeof(Crypto::Hash); ++j) {
      original[i].data[j] = static_cast<uint8_t>(i * 31 + j);
    }
  }
  const std::vector<uint8_t> blob = serializeVector(original);

  std::vector<Crypto::Hash> restored;
  ASSERT_TRUE(tryDeserializeVector(blob, restored));
  ASSERT_EQ(original.size(), restored.size());
  for (size_t i = 0; i < original.size(); ++i) {
    EXPECT_EQ(0, std::memcmp(original[i].data, restored[i].data, sizeof(Crypto::Hash)));
  }
}

TEST(SerializationBounds, LargeButHonestVectorIsAccepted) {
  // Well past the pre-allocation cap: the bound must not become a size limit.
  std::vector<uint32_t> original(50000);
  for (size_t i = 0; i < original.size(); ++i) {
    original[i] = static_cast<uint32_t>(i);
  }
  const std::vector<uint8_t> blob = serializeVector(original);

  std::vector<uint32_t> restored;
  ASSERT_TRUE(tryDeserializeVector(blob, restored));
  ASSERT_EQ(original.size(), restored.size());
  EXPECT_EQ(original.back(), restored.back());
}

// --- Whole protocol objects ------------------------------------------------

TEST(SerializationBounds, TinyTransactionBlobWithHugeInputCountIsRejected) {
  // version | txType | unlockHeight | inputs count ... then nothing.
  std::vector<uint8_t> blob;
  appendVarint(blob, 2);                    // transaction version
  blob.push_back(0x01);                     // txType TX_PQ
  appendVarint(blob, 0);                    // unlockHeight
  appendVarint(blob, uint64_t(1) << 55);    // inputs

  Transaction tx;
  const auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(fromBinaryArray(tx, BinaryArray(blob.begin(), blob.end())));
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
}

TEST(SerializationBounds, TinyBlockBlobWithHugeTransactionCountIsRejected) {
  std::vector<uint8_t> blob;
  appendVarint(blob, 1);                    // majorVersion
  appendVarint(blob, 0);                    // minorVersion
  blob.insert(blob.end(), 32, 0x00);        // previousBlockHash
  appendVarint(blob, uint64_t(1) << 55);    // some later count

  Block block;
  const auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(fromBinaryArray(block, BinaryArray(blob.begin(), blob.end())));
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
}

// --- TX_COMPACT_PQ count limits ---------------------------------------------
//
// The compact family bounds its input and output counts in the serializer,
// before allocation. Inputs stay at the relation's 2; outputs follow the
// multi-output tiers (PQ_COMPACT_MAX_OUTPUTS = 32). The serializer used to
// cap both at 2, so every 3+-output compact transaction failed to serialize
// (toBinaryArray returned a truncated array and getObjectHash NULL_HASH).

namespace {

Transaction makeCompactTx(size_t inputs, size_t outputs) {
  Transaction tx;
  tx.version = TRANSACTION_VERSION_1;
  tx.txType = TX_COMPACT_PQ;
  tx.unlockHeight = 0;
  tx.compactFee = 1000000;
  for (size_t i = 0; i < inputs; ++i) {
    PqInput in;
    in.prevTxid = Crypto::Hash{};
    in.prevTxid.data[0] = static_cast<uint8_t>(i + 1);
    in.prevOutIndex = static_cast<uint32_t>(i);
    in.authPub.assign(PQ_AUTH_PUB_SIZE, static_cast<uint8_t>(0x11 + i));
    in.rhoReveal.assign(PQ_RHO_SIZE, static_cast<uint8_t>(0x22 + i));
    tx.inputs.push_back(in);
  }
  for (size_t j = 0; j < outputs; ++j) {
    PqCompactOutput o;
    o.kemCt.assign(PQ_KEM_CIPHERTEXT_SIZE, static_cast<uint8_t>(j));
    o.encPayload.assign(PQ_COMPACT_PAYLOAD_SIZE, static_cast<uint8_t>(j ^ 0x5a));
    o.spendCommit.data[0] = static_cast<uint8_t>(j);
    TransactionOutput out;
    out.amount = 0;
    out.target = o;
    tx.outputs.push_back(out);
  }
  tx.compactProof.assign(64, 0xab);
  tx.pqSignatures.resize(inputs);
  return tx;
}

// Writes the TX_COMPACT_PQ wire layout field by field, without the count
// checks, so the reader's bounds can be tested on otherwise valid bytes.
BinaryArray writeCompactUnchecked(Transaction tx) {
  BinaryArray ba;
  Common::VectorOutputStream stream(ba);
  BinaryOutputStreamSerializer s(stream);
  s(tx.version, "version");
  s(tx.txType, "tx_type");
  s(tx.compactFee, "compact_fee");
  s(tx.unlockHeight, "unlock_height");
  size_t n = tx.inputs.size();
  s.beginArray(n, "vin");
  for (auto& input : tx.inputs) s(input, "");
  s.endArray();
  n = tx.outputs.size();
  s.beginArray(n, "vout");
  for (auto& output : tx.outputs) s(output, "");
  s.endArray();
  uint64_t extra = tx.extra.size();
  s(extra, "extra");
  uint64_t proof = tx.compactProof.size();
  s(proof, "compact_proof");
  s.binary(tx.compactProof.data(), tx.compactProof.size(), "compact_proof");
  for (auto& sig : tx.pqSignatures) s.binary(sig.data(), sig.size(), "pq_sig");
  return ba;
}

}  // namespace

TEST(SerializationBounds, CompactTransactionWithMaximumOutputsRoundTrips) {
  const Transaction tx = makeCompactTx(PQ_COMPACT_MAX_INPUTS, PQ_COMPACT_MAX_OUTPUTS);
  BinaryArray blob;
  ASSERT_TRUE(toBinaryArray(tx, blob));
  // The unchecked writer reproduces the real serializer byte for byte, so the
  // over-limit blobs below differ from valid ones only in their counts.
  EXPECT_EQ(writeCompactUnchecked(tx), blob);

  Transaction parsed;
  ASSERT_TRUE(fromBinaryArray(parsed, blob));
  EXPECT_EQ(parsed.inputs.size(), PQ_COMPACT_MAX_INPUTS);
  ASSERT_EQ(parsed.outputs.size(), PQ_COMPACT_MAX_OUTPUTS);
  EXPECT_EQ(boost::get<PqCompactOutput>(parsed.outputs.back().target).spendCommit.data[0],
            static_cast<uint8_t>(PQ_COMPACT_MAX_OUTPUTS - 1));
  EXPECT_EQ(toBinaryArray(parsed), blob);

  Crypto::Hash hash;
  ASSERT_TRUE(getObjectHash(tx, hash));
  EXPECT_NE(hash, NULL_HASH);
}

TEST(SerializationBounds, CompactTransactionWithThreeOutputsRoundTrips) {
  const Transaction tx = makeCompactTx(1, 3);
  BinaryArray blob;
  ASSERT_TRUE(toBinaryArray(tx, blob));
  Transaction parsed;
  ASSERT_TRUE(fromBinaryArray(parsed, blob));
  EXPECT_EQ(parsed.outputs.size(), 3u);
}

TEST(SerializationBounds, CompactCountsBeyondLimitsAreRejected) {
  BinaryArray blob;
  EXPECT_FALSE(toBinaryArray(makeCompactTx(1, PQ_COMPACT_MAX_OUTPUTS + 1), blob));
  blob.clear();
  EXPECT_FALSE(toBinaryArray(makeCompactTx(PQ_COMPACT_MAX_INPUTS + 1, 1), blob));
  blob.clear();
  EXPECT_FALSE(toBinaryArray(makeCompactTx(1, 0), blob));

  Transaction parsed;
  EXPECT_FALSE(fromBinaryArray(parsed, writeCompactUnchecked(makeCompactTx(1, PQ_COMPACT_MAX_OUTPUTS + 1))));
  EXPECT_FALSE(fromBinaryArray(parsed, writeCompactUnchecked(makeCompactTx(PQ_COMPACT_MAX_INPUTS + 1, 1))));
  EXPECT_FALSE(fromBinaryArray(parsed, writeCompactUnchecked(makeCompactTx(1, 0))));
  // Control: the same writer at the limit is accepted.
  EXPECT_TRUE(fromBinaryArray(parsed, writeCompactUnchecked(makeCompactTx(PQ_COMPACT_MAX_INPUTS, PQ_COMPACT_MAX_OUTPUTS))));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
