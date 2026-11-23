#include "crypto_pq/PqHash.h"
#include <cstring>
extern "C" void xds_cpq_hash(const uint8_t *input,size_t size,uint8_t out[32]) {
  const auto hash=CryptoPQ::sha3_256(input,size);
  std::memcpy(out,hash.data(),hash.size());
}
