#!/bin/sh
# Standalone qualification build for the Compact PQ amount layer (Linux).
# Needs: gcc/g++ >= 13.2, GMP + MPFR headers/libs, OpenSSL (hash shim only;
# production mixed_hash.cpp uses Core CryptoPQ, byte-identical SHA3-256).
# python3 is needed for the N1 forgery negative (forgery/forgery.sh).
# Usage: DEPS=/path/to/gmp-mpfr-prefix ./build.sh
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
DEPS=${DEPS:-/usr}
B=$(mktemp -d)
CFLAGS="-O2 -fno-strict-aliasing -fno-fast-math -ffp-contract=off -DTARGET=TARGET_AMD64 -maes -mavx2"
INC="-I$ROOT/external/compact-pq/lazer -I$ROOT/external/compact-pq/lazer/src -I$DEPS/include"
gcc $CFLAGS $INC -c "$ROOT/external/compact-pq/lazer/build-native/lazer_amount_only.c" -o "$B/lazer.o"
g++ $CFLAGS $INC -I"$ROOT/external/compact-pq/hexl/include" -I"$ROOT/external/compact-pq/hexl" \
  -c "$ROOT/external/compact-pq/lazer/src/hexl.cpp" "$ROOT"/external/compact-pq/hexl/eltwise/*.cpp \
     "$ROOT"/external/compact-pq/hexl/ntt/*.cpp "$ROOT/external/compact-pq/hexl/number-theory/number-theory.cpp"
mv *.o "$B/" 2>/dev/null || true
gcc -O2 -I"$ROOT/src/CompactPQ" $INC -c "$ROOT/src/CompactPQ/mixed_proof.c" -o "$B/mixed_proof.o"
g++ -O2 -c "$ROOT/tests/CompactPQ/standalone/hash_shim.cpp" -o "$B/hash_shim.o"
gcc -O2 -I"$ROOT/src/CompactPQ" -c "$ROOT/tests/CompactPQ/standalone/cpq_harness.c" -o "$B/harness.o"
g++ "$B"/*.o -L"$DEPS/lib" -Wl,-rpath,"$DEPS/lib" -lgmp -lmpfr -lcrypto -lm -lpthread -o "$B/cpq_harness"
echo "built: $B/cpq_harness"
# Every shipped parameter set must satisfy the modular-lift condition
# (tools/paramgen/lift_check.py; independent review F1, 2026-11-27).
python3 "$ROOT/tools/paramgen/lift_check.py"
# prove_size <case> <file> <expected-size|0> : prove, verify plain, and (for
# the native cases) assert the Stage-1 proof size is unchanged.
prove_size(){
  out=$("$B/cpq_harness" prove "$1" "$2") || { echo "FAIL: prove case $1: $out"; exit 1; }
  echo "case $1: $out"
  if [ "$3" != 0 ]; then
    sz=$(printf '%s' "$out" | sed -n 's/.*size=//p')
    [ "$sz" = "$3" ] || { echo "FAIL: case $1 proof size $sz != pinned $3"; exit 1; }
  fi
  "$B/cpq_harness" verify "$1" "$2" plain
}
# reject <case> <file> <mode> : the verify must print VERIFY_REJECT.
reject(){
  out=$("$B/cpq_harness" verify "$1" "$2" "$3") && { echo "FAIL: case $1 mode $3 ACCEPTED"; exit 1; }
  case "$out" in
    *VERIFY_REJECT*) echo "case $1 mode $3: rejected (expected)";;
    *) echo "FAIL: case $1 mode $3: unexpected output: $out"; exit 1;;
  esac
}
# Native regression: Stage-1 sizes must stay byte-identical, except
# case 2 (shape1): the pinv fix (docs/COMPACT-PQ-HARDENING.md, "Shape1
# production-mask fix") shrinks its z4 response, 23483 -> 23344, and
# case 3 (shape2): the same pinv correction lengthens its z4 response,
# 25647 -> 25659. The F1(b) transcript fix (z3/z4 absorbed before the
# SZ combiner is derived) re-rolls the challenges, so entropy-coded
# lengths can move by a byte: case 2 is 23345 under it; cases 1, 3, 4
# landed unchanged. Per-repetition SZ seeds and per-block l2 domains
# (second transcript change) move case 4 to 28616; 1-3 unchanged.
prove_size 1 "$B/p1.bin" 30835
prove_size 2 "$B/p2.bin" 23345
prove_size 3 "$B/p3.bin" 25659
prove_size 4 "$B/p4.bin" 28616
# Tier case: 6 notes (2-in/4-out) on the tier6 parameter set. Tier sizes
# are pinned from the 2026-11-29 regeneration (Bprime derived from the
# relation, lift condition enforced): 36780 / 36789 / 47317 / 65860 / 103631.
prove_size 5 "$B/p5.bin" 36780
start=$(date +%s%N); "$B/cpq_harness" verify 5 "$B/p5.bin" plain >/dev/null; end=$(date +%s%N)
echo "case 5 verify time: $(( (end-start)/1000000 )) ms"
# Padded tier case: 5 active notes ride the 6-note tier (one dummy note).
prove_size 6 "$B/p6.bin" 36789
# Native-count shape whose K = 2 carry cannot close (0-in/4-out, public out,
# fee): routed to tier6. Before 2026-12-04 honest proving failed here.
prove_size 16 "$B/p16.bin" 36762
for mode in tamper fee; do reject 16 "$B/p16.bin" "$mode"; done
reject 16 "$B/p16.bin" cross1
reject 1 "$B/p1.bin" tamper
reject 1 "$B/p1.bin" fee
# F-5 negatives for the tier case: every mode must reject.
for mode in tamper fee trunc swap dup wamt; do reject 5 "$B/p5.bin" "$mode"; done
# Cross-tier replay in both directions must reject.
reject 5 "$B/p5.bin" cross1
reject 1 "$B/p1.bin" cross5
reject 6 "$B/p6.bin" cross5
reject 5 "$B/p5.bin" cross6
# Tier cases 7/8/9: tier10 (2-in/8-out), tier18 (2-in/16-out), tier34
# (2-in/32-out -- the full multi-output target).
for c in 7:47317 8:65860 9:103631; do
  size=${c#*:}; c=${c%:*}
  prove_size $c "$B/p$c.bin" $size
  start=$(date +%s%N); "$B/cpq_harness" verify $c "$B/p$c.bin" plain >/dev/null; end=$(date +%s%N)
  echo "case $c verify time: $(( (end-start)/1000000 )) ms"
  for mode in tamper fee trunc swap dup wamt; do reject $c "$B/p$c.bin" "$mode"; done
done
# Cross-tier replay against a neighbouring tier, both directions.
reject 7 "$B/p7.bin" cross5
reject 5 "$B/p5.bin" cross7
reject 8 "$B/p8.bin" cross7
reject 7 "$B/p7.bin" cross8
reject 9 "$B/p9.bin" cross8
reject 8 "$B/p8.bin" cross9
# Production-distribution mask cases (10-15): the regression class that
# hid behind ternary masks. Both 1-note shapes (10 = 0-in/1-out,
# 11 = 1-in/0-out) get 24 fresh-mask runs; every other native set and
# tier6 get 6. All must ACCEPT; the negatives must still REJECT.
prod_accept(){
  CPQ_RUN=$3 "$B/cpq_harness" prove "$1" "$2" >/dev/null || { echo "FAIL: prod prove case $1 run $3"; exit 1; }
  out=$(CPQ_RUN=$3 "$B/cpq_harness" verify "$1" "$2" plain) || { echo "FAIL: prod verify case $1 run $3: $out"; exit 1; }
  case "$out" in *VERIFY_ACCEPT*) :;; *) echo "FAIL: prod verify case $1 run $3: $out"; exit 1;; esac
}
for run in $(seq 0 23); do
  prod_accept 10 "$B/prod10.bin" $run
  prod_accept 11 "$B/prod11.bin" $run
done
echo "production cases 10/11: 24 fresh-mask runs each, all ACCEPT"
for run in 0 1 2 3 4 5; do
  for c in 12 13 14 15; do prod_accept $c "$B/prod$c.bin" $run; done
done
echo "production cases 12-15: 6 fresh-mask runs each, all ACCEPT"
CPQ_RUN=0 "$B/cpq_harness" prove 10 "$B/prod10.bin" >/dev/null
CPQ_RUN=0 "$B/cpq_harness" prove 11 "$B/prod11.bin" >/dev/null
for mode in tamper fee trunc swap dup wamt; do
  CPQ_RUN=0 reject 10 "$B/prod10.bin" "$mode"
  CPQ_RUN=0 reject 11 "$B/prod11.bin" "$mode"
done
# Stack regression: the daemon verifies on 1 MiB coroutine stacks
# (src/System/Dispatcher.cpp CRYPTO_COROUTINE_STACK_SIZE) and Windows
# threads default to 1 MiB. Every case, tier34 included, must verify
# with a 1 MiB main-thread stack. Before the heap move in the SZ
# accumulators (1e356d8c), cases 7-9 crashed here.
for c in 1 2 3 4 5 6 7 8 9; do
  out=$( (ulimit -s 1024 && "$B/cpq_harness" verify $c "$B/p$c.bin" plain) 2>&1 ) || { echo "FAIL: case $c verify at 1 MiB stack: $out"; exit 1; }
  case "$out" in *VERIFY_ACCEPT*) :;; *) echo "FAIL: case $c verify at 1 MiB stack: $out"; exit 1;; esac
done
echo "1 MiB stack: cases 1-9 verify ACCEPT"
# N1 forgery negative: a cheating prover that picks z4 after the SZ
# combiner V is known must not get a mint past the stock verifier.
DEPS=$DEPS sh "$ROOT/tests/CompactPQ/standalone/forgery/forgery.sh" "$ROOT" "$B"
