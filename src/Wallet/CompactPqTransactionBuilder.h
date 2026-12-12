#pragma once
#include "PqTransactionBuilder.h"
#include "CryptoNoteCore/CompactPqValidation.h"
#ifdef DISCRETE_COMPACT_PQ
#include "CompactPQ/delivery.h"

namespace CryptoNote {
// The wallet supplies the original output and its recovered opening. Consensus
// independently resolves the original output from its own blockchain database.
struct CompactPqSpendInput {
  CompactPqResolvedInput source;
  CompactPQ::Opening opening;
  uint32_t depositIndex = PQ_PRIMARY_DEPOSIT;
};
struct CompactPqSendOutput {
  PqSendOutput recipient;
  bool hidden = true;
};
Transaction buildCompactPqTransaction(const std::vector<CompactPqSpendInput>&,
    const std::vector<CompactPqSendOutput>&,const std::vector<PqInputAuth>&,
    const Crypto::Hash& chainId,uint64_t fee,const std::vector<uint8_t>& extra = {},
    std::vector<CompactPQ::Opening>* senderOpenings = nullptr);
// senderOpenings, when requested, is replaced only after final verification.
// Its entries follow output order; the caller must not export change openings.
// Uses the actual Core transaction's ordered input references and output lock.
bool scanCompactPqOutput(const TransactionPrefix&,uint32_t outputIndex,
    const CryptoPQ::KemSecretKey&,const CryptoPQ::DsaPublicKey&,
    const Crypto::Hash& chainId,CompactPQ::Opening&);
bool scanCompactPqOutput(const TransactionPrefix&,uint32_t outputIndex,
    const CryptoPQ::KemSecretKey&,const CryptoPQ::DsaPublicKey&,
    const Crypto::Hash& chainId,CompactPQ::Opening&,CompactPQ::DepositScan* deposits);
}
#endif
