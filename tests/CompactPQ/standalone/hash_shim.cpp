/* Test-only shim: production mixed_hash.cpp uses Core CryptoPQ (liboqs
 * FIPS SHA3-256). OpenSSL EVP_sha3_256 is the same function, byte-identical. */
#include <openssl/evp.h>
#include <cstdint>
#include <cstddef>
extern "C" void xds_cpq_hash(const uint8_t *input, size_t size, uint8_t out[32]) {
  unsigned int len = 0;
  EVP_Digest(input, size, out, &len, EVP_sha3_256(), nullptr);
}
