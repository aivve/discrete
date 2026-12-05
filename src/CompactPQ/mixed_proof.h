#ifndef XDS_COMPACT_PQ_MIXED_PROOF_H
#define XDS_COMPACT_PQ_MIXED_PROOF_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
enum { XDS_CPQ_COMMIT_BYTES=336, XDS_CPQ_MASK_COEFFS=768, XDS_CPQ_MAX_PROOF=131072 };
/* Slot layout: inputs occupy slots [0, XDS_CPQ_MAX_INPUTS), outputs slots
 * [XDS_CPQ_MAX_INPUTS, XDS_CPQ_MAX_NOTES). The four native parameter sets
 * cover 1-4 active notes; tier sets (6/10/18/34 notes, multi-output design)
 * slot in above them. This build ships all four tiers; active counts
 * with no parameter set return XDS_CPQ_UNSUPPORTED. */
enum { XDS_CPQ_MAX_INPUTS=2, XDS_CPQ_MAX_OUTPUTS=32, XDS_CPQ_MAX_NOTES=34 };
typedef enum {
  XDS_CPQ_OK=0, XDS_CPQ_ARGUMENT=1, XDS_CPQ_STATEMENT=2,
  XDS_CPQ_WITNESS=3, XDS_CPQ_CAPACITY=4, XDS_CPQ_INVALID_PROOF=5,
  XDS_CPQ_UNSUPPORTED=6
} xds_cpq_result;
/* Slots are in0,in1,out0,out1,... in slot order. Inactive slots MUST be
 * all zero. public_in/out are checked aggregates from the resolved
 * transaction, in atomic units. prefix_hash binds network, version, real
 * outpoints and complete outputs.
 * This type is an API object, never a wire struct (padding is not serialized).
 */
typedef struct {
  uint8_t input_count, output_count;
  uint64_t public_in, public_out, fee;
  uint8_t prefix_hash[32];
  uint8_t commitments[XDS_CPQ_MAX_NOTES][XDS_CPQ_COMMIT_BYTES];
} xds_cpq_statement;
typedef struct {
  uint64_t amounts[XDS_CPQ_MAX_NOTES];
  int16_t masks[XDS_CPQ_MAX_NOTES][XDS_CPQ_MASK_COEFFS];
} xds_cpq_witness;
/* No filesystem, subprocess, node state or RNG calls. coins must be fresh CSPRNG
 * output for each proof; the prover hedges them internally (F-8) as
 * H("XDS-CPQ-HEDGED-COINS-v2" || coins || H(witness) || pp), so a repeating
 * RNG alone cannot reuse mask randomness across distinct witnesses. Caller
 * retains ownership of, and must erase, witness.
 * Output buffers must not overlap inputs. *proof_size is zero on every failure.
 */
xds_cpq_result xds_cpq_prove(const xds_cpq_statement *, const xds_cpq_witness *,
  const uint8_t coins[32], uint8_t *proof, size_t capacity, size_t *proof_size);
xds_cpq_result xds_cpq_verify(const xds_cpq_statement *, const uint8_t *proof, size_t proof_size);
/* 1 when this process can prove and verify: MPFR built thread-safe and the
 * backend initialized. Otherwise every prove/verify returns
 * XDS_CPQ_UNSUPPORTED, so a node should refuse to start rather than reject
 * every compact proof. */
int xds_cpq_environment_ok(void);
xds_cpq_result xds_cpq_commit(uint64_t amount, const int16_t *mask, size_t mask_count,
  uint8_t *commitment, size_t commitment_size);
#ifdef __cplusplus
}
#endif
#endif
