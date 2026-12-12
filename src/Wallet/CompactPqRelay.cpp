#include "CompactPqRelay.h"
#ifdef DISCRETE_COMPACT_PQ
#include <future>
#include <memory>

namespace CryptoNote {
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
