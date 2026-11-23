#include "CompactPqRelay.h"
#ifdef DISCRETE_COMPACT_PQ
#include "WalletLedgerConsumer.h"
#include "PqTxType.h"
#include "CryptoNoteCore/TransactionApi.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include <future>
#include <memory>
#include <algorithm>

namespace CryptoNote {
void reserveCompactPqTransaction(WalletLedgerConsumer& consumer,const Transaction& tx) {
  if(tx.txType!=TX_COMPACT_PQ||tx.inputs.empty()||tx.inputs.size()>2)
    throw std::runtime_error("invalid compact reservation");
  const auto available=consumer.state().compactSpendableInputs();
  std::vector<std::pair<Crypto::Hash,uint32_t>> selected;
  for(const auto& variant:tx.inputs) {
    const auto* input=boost::get<PqInput>(&variant);
    if(!input)
      throw std::runtime_error("invalid compact input selection");
    const auto reference=std::make_pair(input->prevTxid,input->prevOutIndex);
    if(std::find(selected.begin(),selected.end(),reference)!=selected.end())
      throw std::runtime_error("duplicate compact input selection");
    selected.push_back(reference);
    bool found=false;
    for(const auto& source:available)
      if(source.source.prevTxid==input->prevTxid&&source.source.prevOutIndex==input->prevOutIndex){found=true;break;}
    if(!found)throw std::runtime_error("selected compact input is no longer available; prepare again");
  }
  const auto txid=getObjectHash(tx);
  try {
    const auto error=consumer.addUnconfirmedTransaction(*createTransactionPrefix(tx));
    if(error)throw std::system_error(error,"cannot reserve compact inputs");
    if(!consumer.getKnownPoolTxIds().count(txid))
      throw std::runtime_error("compact input reservation was not recorded");
  } catch(...) {consumer.removeUnconfirmedTransaction(txid);throw;}
}
void relayCompactPqTransaction(const Transaction& tx,const std::function<void()>& reserve,
  const std::function<void()>& rollback,const CompactPqRelay& relay) {
  reserve();
  try {
    // Keep the promise alive even if a node implementation throws after queueing
    // its completion. Normal INode callbacks are invoked exactly once.
    auto completion=std::make_shared<std::promise<std::error_code>>();
    auto future=completion->get_future();
    relay(tx,[completion](std::error_code error){completion->set_value(error);});
    const auto error=future.get();
    if(error)throw std::system_error(error,"failed to relay confidential transfer");
  } catch(...) {rollback();throw;}
}
}
#endif
