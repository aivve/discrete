# Published Lattice Estimator run for the compact-PQ parameter sets

`compact_pq_estimator.py` feeds every shipped parameter set to the published
Lattice Estimator (Albrecht et al., github.com/malb/lattice-estimator). It reads
the instances from the headers' own comment blocks (`src/CompactPQ/*_param*.h`),
so it cannot drift from what ships. It also covers the outer amount commitment.

Run (2026-11-26/27): SageMath 10.7 (conda-forge, user-space micromamba in WSL
Ubuntu 24.04), estimator at commit `1d5c3f5c2365ea41c536805626d3f937c4412e55`
(2026-11-20), the commit pinned in docs/COMPACT-PQ-HARDENING.md Stage 3.

    PYTHONPATH=<lattice-estimator> sage -python tools/paramgen/estimator/compact_pq_estimator.py rough
    PYTHONPATH=<lattice-estimator> sage -python tools/paramgen/estimator/compact_pq_estimator.py full

`rough` is `SIS/LWE.estimate.rough` (core-SVP, ADPS16: 2^0.292β classical,
2^0.265β quantum), the model the generator's δ targets are stated in. `full` is
`estimate` with the MATZOV reduction cost model (arora-gb, bkw and
bdd_mitm_hybrid excluded as hopeless at these dimensions). Results:
`results_rough.json`, `results_full.json` (one row per instance; `log2_rop` is
the cheapest attack's cost, `beta` its block size).

## Instances

- Proof knowledge soundness: `MSIS(k, M, 2^b)` -> `SIS(n = 64k, m = 64M, q, ||.||_2 <= 2^b)`.
- Proof zero-knowledge: `MLWE(s, e, [-1,1])` -> `LWE(n = 64s, m = 64e, q, Xs = Xe = U{-1,0,1})`,
  with the deployed sample count and with unlimited samples. With unlimited
  samples a ternary error is linearisable (Arora-GB ~2^63); that is a property of
  the m = ∞ model, not of the deployed instance, so the rough run reports it in
  a separate `arora-gb_log2_rop` field and ranks the lattice attacks.
- Amount-commitment binding: `SIS(192, 832, 12289, ||.||_2 <= sqrt(64 + (2B)^2))`
  for mask bounds B = 49 (shipped), 45, 43.
- Amount-commitment hiding: knapsack-LWE of the 12 mask polynomials,
  `LWE(n = 576, m = 192, 12289, U{-2..2})`.

## Results (log2 cost of the cheapest attack)

| instance | rough (core-SVP) | β | full (MATZOV) |
|---|---|---|---|
| shape1 MSIS / MLWE | 184.3 / 179.4 | 631 / 614 | 208.9 / 204.6 |
| shape2 MSIS / MLWE | 181.9 / 179.4 | 623 / 614 | 206.7 / 204.6 |
| shape3 MSIS / MLWE | 185.1 / 179.8 | 634 / 615 | 209.8 / 205.0 |
| mixed MSIS / MLWE | 183.4 / 179.8 | 628 / 615 | 208.2 / 205.0 |
| tier6 MSIS / MLWE | 181.9 / 179.8 | 623 / 615 | 206.8 / 205.0 |
| tier10 MSIS / MLWE | 181.9 / 179.8 | 623 / 615 | 206.8 / 205.0 |
| tier18 MSIS / MLWE | 181.9 / 179.8 | 623 / 615 | 206.9 / 205.0 |
| tier34 MSIS / MLWE | 182.2 / 179.8 | 624 / 615 | 207.2 / 205.0 |
| commitment binding B=49 | 180.7 | 619 | 201.3 |
| commitment binding B=45 | 190.4 | 652 | 210.3 |
| commitment binding B=43 | 195.6 | 670 | 215.2 |
| commitment hiding | 168.8 (usvp) | 578 | 186.3 (bdd) |

MLWE rows are the deployed-sample regime; the unlimited-sample lattice numbers
are identical. For comparison, ML-DSA-65's published core-SVP levels are
2^186 for MSIS (β 638) and 2^182 for MLWE (β 624).

Reading: the published estimator agrees with the generator's internal δ model
for every set (MSIS β 623–634 against the δ ≈ 1.0029 target; MLWE β 614–615).
Every proof-system instance is at the ML-DSA-65 tier within ~3 bits on
core-SVP. The weakest soundness-relevant term is the amount-commitment binding
at the shipped mask bound B = 49 (2^180.7 core-SVP), about one bit under the
weakest proof MSIS (2^181.9). B = 43 lifts binding to 2^195.6, so the soundness
minimum becomes the proof MSIS. The weakest term overall is commitment hiding
(2^168.8 core-SVP, 2^153 quantum). That bounds amount privacy, not
inflation, and is independent of B. End-to-end soundness stays ≈128-bit because
of the 2^-127 knowledge error (HARDENING.md F-6). None of this covers QROM
soundness or the hybrid/sieving variants the external reviewer may want to run.

These are hardness numbers only. The 2^-127 knowledge error also needs the
modular-lift condition (`tools/paramgen/lift_check.py`), which the tier sets
failed until the 2026-11-29 regeneration. That regeneration moved only z4-side
constants, so the instances above, and their results, are unchanged.
