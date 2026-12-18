# ξ-proof benchmark fixture

Shared fixture and one-core harness for choosing the ξ-proof construction
(DISCRETE-AUTH-SPEC-001 v0.6, sections 8.2 to 8.4). The same fixture and security targets
apply to every candidate family: zero-knowledge binary-field FRI/STARK first, then
commit-and-open MPC-in-the-head as a comparison.

## Files

| File | Content |
|---|---|
| `gen_xi_proof_vectors.py` | generator; stdlib plus `dilithium-py` for full ML-DSA-65 keys |
| `xi_proof_relation.json` | the relation ρ_key = SHAKE256(ξ ‖ 06 ‖ 05)[0..32]: 3 valid witnesses, 4 cases where no proof may exist |
| `xi_proof_transcript.json` | the bound context of 8.2: a base context and 6 single-field mutations |
| `bench_xi_proof.py` | one-core harness with a strict run contract: proof bytes, CLI and in-process verifier time, peak RSS, block replay |

Regenerate with `python3 -I gen_xi_proof_vectors.py`. The generator asserts every value
below before it writes anything.

## Cross-checks

- ξ = `000102…1f` gives ρ_key `48683d91…6bd4c27`. Swapping the suffix to `05 06` gives
  `33007cb7…98169ae2`. Both match Dado's fixture, which he checked in Node and .NET.
- The spec 5.1 main-key ξ gives ρ_key `05cdbf2b…484cea27`.
- `dilithium-py` `key_derive` reproduces the liboqs-derived deposit-key vector of
  spec 5.1, including SHA3-256 of the full public key (`39e9d600…f81c597a`).

## Relation cases

- `valid/*`: a correct candidate proves and verifies.
- `invalid/suffix-0506` and `invalid/sha3-256-padding`: the statement is what a candidate
  with the wrong keygen suffix or with SHA3-256 padding (0x06 instead of 0x1F) would
  compute. A correct candidate cannot prove it. These two cases catch the most likely
  circuit bugs.
- `invalid/xi-bit-flip` and `invalid/xi-31-bytes`: the witness does not satisfy the
  relation.

## Transcript cases

Layout: `domain ASCII ‖ LE16(suite_id) ‖ chain_id ‖ SHA3-256(spend_pub) ‖ LE32(key_ref) ‖
digest_v3`. `chain_id` and `digest_v3` are fixed test values; digest v3 is not implemented
yet. The harness makes one proof for `base` and verifies it under each mutation: chain id,
a second full key with the same ρ_key prefix, key_ref, digest v3, suite id and domain.
Each must be rejected.

## Candidate interface

All messages are one JSON object on stdin, hex for byte strings.

**Prover**

- `{"op":"prove","xi","rho_key","context"}`: write the raw proof bytes to stdout and exit 0.
- `{"op":"well_formed_invalid", …}`: same input; write a proof that decodes and reaches the
  full verifier but must be rejected there (for example, one corrupted response inside a
  well-formed proof).
- If the witness does not satisfy the statement, write nothing and exit **2**. Any other
  non-zero exit is a crash.

**Verifier**

- `{"op":"noop"}`: print `{"result":"noop"}` without verifying anything (start-up cost).
- `{"op":"verify","rho_key","context","proof"}`: print
  `{"result":"accept"|"reject","stage":"…","verify_ns":N}`.
- `{"op":"verify_block","items":[{"rho_key","context","proof"},…]}`: print
  `{"results":["accept"|"reject",…],"verify_ns":N}`.
- `stage` says where a reject happened: `decode` or `precheck` for early rejects, `full`
  for a complete verification. `verify_ns` is the in-process verification time; it is
  optional but needed for qualification.

## Run contract

A run fails, and the harness exits non-zero, on any of these:

- a missing proof for a valid witness, a missing row or a transcript or block section that
  could not run;
- a prover exit other than 0 for a valid witness, or other than 2 (with no output) for an
  invalid one;
- a verifier exit other than 0, a response that is not exactly one JSON line with the
  required keys, an unknown result, or results that differ between repeats;
- a crash or a timeout (`--timeout`, default 120 s per process);
- a well-formed invalid proof that is not rejected at stage `full`;
- any verdict other than the expected one.

`--selftest` runs an insecure toy candidate that must pass, then six broken candidates
that must each fail the run: a valid prover that exits 3, a verifier that prints accept
and exits 5, a crash on an invalid witness, two response lines, a well-formed invalid
proof rejected at decode, and a verifier that hangs.

## Block replay

The harness builds a bounded block of `--block-proofs` items (default 16): half with
distinct keys, half one key under repeated keyRefs, each with its own digest. It sends
them in one `verify_block` call and records CLI wall time, in-process time and peak RSS.
The per-block proof-byte and verification-unit ceilings are not fixed yet (spec 8.2 rule
5); set `--block-proofs` to the proposed ceiling for the qualifying run.

## What to report

- Proof bytes, verifier wall time (median and max) and peak RSS for every case. Early
  rejects (`decode`, `precheck`) and rejects after full verification are listed
  separately.
- Prover wall time and peak RSS for the valid cases.
- Raw CLI wall time and in-process `verify_ns` side by side. `startup/noop` measures
  process start-up alone.
- The block replay row for both profiles.
- The SHA3-256 of both fixture files, which the harness records, so everyone runs the same
  pinned fixture.
- Host: CPU model, the core used, and `shake256_200k_calls_s`, a one-core SHAKE256
  yardstick, so results from different machines can be compared. Prefer a low-end x86-64
  core with a fixed frequency.
- Security target: one parameter set at NIST category 1 and, where feasible, one at
  category 3 (spec 8.3 rule 3). Use the same targets for every family, and state the
  knowledge-soundness and zero-knowledge bounds at those parameters.

Results are inputs to gate 2. They do not replace the explicit multi-proof, multi-key QROM
argument or the independent verifier (spec 8.3).
