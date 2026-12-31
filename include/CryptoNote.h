// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2016-2026, The Karbo developers
// Copyright (c) 2026, The Discrete developers
//
// Discrete — post-quantum-only cryptocurrency.
// ECC-based types (KeyInput, KeyOutput, AccountPublicAddress with ECC keys)
// have been removed. Only PQ wire types remain.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <boost/variant.hpp>
#include "android.h"
#include "CryptoTypes.h"
#include "PqAddress.h"

namespace CryptoNote {

// ---------------------------------------------------------------------------
// Block coinbase input (genesis / miner reward)
// ---------------------------------------------------------------------------
struct BaseInput {
  uint32_t blockIndex;
};

// Legacy ECC ring-sig input — kept as a stub for compilation.
// MUST NOT appear in any valid Discrete transaction; the consensus layer
// rejects transactions that contain KeyInput at the semantic-check stage.
struct KeyInput {
  uint64_t amount;
  std::vector<uint32_t> outputIndexes;
  Crypto::KeyImage keyImage;
};

// Legacy ECC stealth output — stub for compilation only.
struct KeyOutput {
  Crypto::PublicKey key;
};

// ---------------------------------------------------------------------------
// PQ wire types (the only transaction input/output types in Discrete)
// ---------------------------------------------------------------------------
// Fixed-size blob sizes (consensus-enforced).
constexpr size_t PQ_KEM_CIPHERTEXT_SIZE = 1088;  // ML-KEM-768 ciphertext
constexpr size_t PQ_ENC_PAYLOAD_SIZE    = 56;    // ChaCha20-Poly1305(rho||LE64(T)): 40 ct + 16 tag
constexpr size_t PQ_AUTH_PUB_SIZE       = 1952;  // ML-DSA-65 public spend key
constexpr size_t PQ_RHO_SIZE            = 32;
constexpr size_t PQ_SIGNATURE_SIZE      = 3309;  // ML-DSA-65 signature
// SINGLE policy inputs (DISCRETE-AUTH-SPEC-001 v0.6, 6.1 and 7.1).
constexpr size_t PQ_POLICY_SIZE         = 70;    // version|template|LE16 suite|hash|LE16 suite|hash
constexpr size_t PQ_SLH_PUB_SIZE        = 48;    // SLH-DSA-SHAKE-192s public key
constexpr size_t PQ_SLH_SIGNATURE_SIZE  = 16224; // SLH-DSA-SHAKE-192s signature

// PqInput::keyRef value meaning "this input carries its own spend key".
constexpr uint32_t PQ_NO_KEY_REF = 0xFFFFFFFFu;

// One PQ input (no embedded signature — ML-DSA signatures live in Transaction.pqSignatures).
//
// Two wire forms share this one in-memory type:
//
//   key-carrying (tag 0x10)   prevTxid, prevOutIndex, authPub, rhoReveal
//   key-reference (tag 0x13)  prevTxid, prevOutIndex, keyRef,  rhoReveal
//
// A key-reference input is authorized by the same ML-DSA key as an EARLIER
// key-carrying input of the same transaction, named by its index. It carries no
// key and no signature of its own: the one signature of the input it references
// covers the whole transaction body, which includes this input's outpoint and
// rho. That turns the marginal cost of spending another output of the same key
// from ~5.3 KB (key + signature) into ~70 bytes.
//
// `authPub` is ALWAYS populated in memory, whichever form the input has on the
// wire — the deserializer copies it from the referenced input — so ownership,
// nullifier and scanning code never has to distinguish the two forms. Only the
// serializer, the signature count and the consensus structure checks read keyRef.
//
// Key references are a consensus change that is implemented but not scheduled:
// see parameters::PQ_GROUPED_AUTH_HEIGHT. Grouping is optional; the signer picks
// the form, and every signature binds it.
//
// SINGLE policy inputs (rescue fork, parameters::PQ_SINGLE_HEIGHT) add a third
// wire form for outputs that commit to a policy instead of an ML-DSA key:
//
//   policy-carrying (tag 0x14)  prevTxid, prevOutIndex, policy, primaryPub, rhoReveal
//
// `policy` holds the 70-byte policy (spec 6.1) and `authPub` the 48-byte
// SLH-DSA-SHAKE-192s primary key. A key-reference input (0x13) may name a
// policy-carrying input; the deserializer then copies both fields. A legacy
// input has an empty `policy`. The spec's `form` field is `policy.empty() ?
// LEGACY : POLICY`; `path` follows from the transfer type (RECOVERY for legacy
// inputs of TX_PQ_RECOVERY, NORMAL otherwise). Both are bound by transcript v3.
struct PqInput {
  Crypto::Hash         prevTxid;
  uint32_t             prevOutIndex;
  std::vector<uint8_t> authPub;     // PQ_AUTH_PUB_SIZE bytes (legacy) or PQ_SLH_PUB_SIZE (policy)
  std::vector<uint8_t> rhoReveal;   // PQ_RHO_SIZE bytes
  uint32_t             keyRef = PQ_NO_KEY_REF;  // index of the input carrying this key
  std::vector<uint8_t> policy;      // empty (legacy) or PQ_POLICY_SIZE bytes
};

inline bool isPqPolicyInput(const PqInput& in) { return !in.policy.empty(); }

// One PQ output target. Amount is plain (in TransactionOutput.amount).
struct PqOutput {
  std::vector<uint8_t> kemCt;       // PQ_KEM_CIPHERTEXT_SIZE bytes
  std::vector<uint8_t> encPayload;  // PQ_ENC_PAYLOAD_SIZE bytes
  Crypto::Hash         spendCommit; // SHA3-256(spend_pub || rho)
};

// ---------------------------------------------------------------------------
// Coinbase output (miner reward / genesis Treasury Reserve batch).
// Stripped form: only the spend commitment, no KEM ciphertext or AEAD payload.
// The rho is publicly derivable as coinbaseRho(spendPub, height, outputIndex),
// so the recipient doesn't need an encrypted delivery — they recompute it.
// Wire tag: 0x11 (distinct from PqOutput 0x10).
// ---------------------------------------------------------------------------
struct CoinbaseOutput {
  Crypto::Hash spendCommit;  // SHA3-256(kDomainSpendCommit || spendPub || rho)
};

// ---------------------------------------------------------------------------
// Transaction input/output variant types.
// KeyInput is removed — the consensus layer rejects any transaction carrying it.
// KeyOutput is kept in the variant so existing visitor code compiles, but the
// serializer throws if it encounters tag 0x2 (KeyOutput) on the wire, and
// Blockchain::checkTransactionInputs rejects any tx whose outputs aren't PqOutput.
// ---------------------------------------------------------------------------
typedef boost::variant<BaseInput, PqInput> TransactionInput;
typedef boost::variant<KeyOutput, PqOutput, CoinbaseOutput> TransactionOutputTarget;

struct TransactionOutput {
  uint64_t amount;
  // Per-output spend lock: the output is unspendable until the chain reaches
  // this block height. 0 = no lock (immediately spendable once mature). This is
  // a consensus field, distinct from the per-tx TransactionPrefix.unlockHeight:
  // it lets one transaction time-lock some outputs (e.g. a vesting payment or a
  // genesis Treasury Reserve batch) while leaving others (e.g. change) spendable.
  uint64_t unlockHeight = 0;
  TransactionOutputTarget target;
};

using TransactionInputs = std::vector<TransactionInput>;

struct TransactionPrefix {
  uint8_t  version;
  uint8_t  txType = 0;   // PQ sub-type (TX_PQ / TX_FREE_REG); 0 for coinbase
  uint64_t unlockHeight;
  TransactionInputs inputs;
  std::vector<TransactionOutput> outputs;
  std::vector<uint8_t> extra;
};

struct Transaction : public TransactionPrefix {
  // ML-DSA-65 signatures: one fixed-size array per KEY-CARRYING input (PqInput
  // with keyRef == PQ_NO_KEY_REF), in input order. Key-reference
  // inputs have none. Analogous to CN's ring-sig vector; size enforced at
  // compile time. Empty for coinbase (BaseInput only) and TX_FREE_REG (no inputs).
  std::vector<std::array<uint8_t, PQ_SIGNATURE_SIZE>> pqSignatures;
  // TX_PQ_RECOVERY only: one xi-proof per key-carrying input, in input order,
  // in place of pqSignatures (which is then empty). Each is a length-prefixed
  // blob of at most parameters::MAX_XI_PROOF_SIZE bytes; the transaction hash
  // covers them, so a block commits to its proof bytes.
  std::vector<std::vector<uint8_t>> pqXiProofs;
  // SINGLE policy inputs: one SLH-DSA-SHAKE-192s signature (PQ_SLH_SIGNATURE_SIZE
  // bytes) per key-carrying POLICY input, in input order, after the ML-DSA
  // signatures or xi-proofs. pqSignatures and pqXiProofs then count only the
  // key-carrying LEGACY inputs. Empty in every transaction without a policy
  // input, so those serialize exactly as before the rescue fork.
  std::vector<std::vector<uint8_t>> pqPolicySignatures;
};

constexpr size_t PQ_VIEW_PUB_SIZE = 1184;  // ML-KEM-768 encapsulation key

// Legacy ECC address type — kept as a stub for code that references it but
// must never appear in any valid Discrete transaction or wallet.
struct AccountPublicAddress {
  Crypto::PublicKey spendPublicKey;
  Crypto::PublicKey viewPublicKey;
};

struct ParentBlock {
  uint8_t  majorVersion;
  uint8_t  minorVersion;
  Crypto::Hash previousBlockHash;
  uint16_t transactionCount;
  std::vector<Crypto::Hash> baseTransactionBranch;
  Transaction baseTransaction;
  std::vector<Crypto::Hash> blockchainBranch;
};

struct BlockHeader {
  uint8_t  majorVersion;
  uint8_t  minorVersion;
  uint32_t nonce;
  uint64_t timestamp;
  Crypto::Hash previousBlockHash;
};

struct Block : public BlockHeader {
  ParentBlock parentBlock;
  Transaction baseTransaction;
  // DiscretePower PoW signature: exactly one ML-DSA-65 signature (DISCRETE_POWER_SIG_LEN =
  // 3309 bytes), serialized OUTSIDE the hashing blob. The block-v1 ID commits to
  // it through a 32-byte SHAKE-256 witness, while admission independently verifies
  // the signature-bound PoW for every new proof-bearing ID. The miner signs
  // m = SHAKE256("DiscretePower/v2/sign" || H) every attempt;
  // this same signature is the tape injected into yespower-discrete AND the reward
  // binding (there is no separate reward signature). See
  // https://docs.discrete.cash/#/consensus/pow.
  std::vector<uint8_t> signature;
  std::vector<Crypto::Hash> transactionHashes;
};

// ECC account keys — stub only; Discrete wallets use PqWallet.
struct AccountKeys {
  AccountPublicAddress address;
  Crypto::SecretKey spendSecretKey;
  Crypto::SecretKey viewSecretKey;
};

struct KeyPair {
  Crypto::PublicKey publicKey;
  Crypto::SecretKey secretKey;
};

using BinaryArray = std::vector<uint8_t>;

}  // namespace CryptoNote
