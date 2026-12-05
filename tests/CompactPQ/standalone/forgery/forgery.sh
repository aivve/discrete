#!/bin/sh
# N1 forgery negative (permanent). Builds a CHEATING prover from this tree
# (apply_cheat.py patches a copy; the tree itself is untouched), forges a
# 1-in/1-out mint (hidden 1,000 in, 100,000,000,000 out) by choosing a
# short z4 AFTER the Schwartz-Zippel combiner V is known, and requires
# that the STOCK verifier rejects it.
#
# Against 496c4c22 (z3/z4 never hashed) this forgery is accepted: V is the
# same before and after the z4 swap, and the stock verifier returns ACCEPT
# (docs/COMPACT-PQ-HARDENING.md, "Schwartz-Zippel domains and N1 forgery
# negative"). With z3/z4 bound into the transcript, swapping z4 changes V
# and the proof is rejected.
#
# usage: forgery.sh <repo-root> <harness-build-dir>   (DEPS as for build.sh)
set -e
ROOT=$1; B=$2; DEPS=${DEPS:-/usr}
H=$(cd "$(dirname "$0")" && pwd)
F=$B/forgery; rm -rf "$F"; mkdir -p "$F"
command -v python3 >/dev/null || { echo "FAIL: forgery negative needs python3"; exit 1; }
CFLAGS="-O2 -fno-strict-aliasing -fno-fast-math -ffp-contract=off -DTARGET=TARGET_AMD64 -maes -mavx2"
# Cheating copy, assertions off so the forger finishes on fixed builds too.
cp -r "$ROOT/external/compact-pq/lazer" "$F/lazer"
mkdir -p "$F/CompactPQ"; cp "$ROOT"/src/CompactPQ/*.h "$ROOT"/src/CompactPQ/mixed_proof.c "$F/CompactPQ/"
python3 "$H/apply_cheat.py" "$ROOT/external/compact-pq/lazer/src/lin-proofs.c" "$F/lazer/src/lin-proofs.c" \
  "$ROOT/src/CompactPQ/mixed_proof.c" "$F/CompactPQ/mixed_proof.c"
sed 's/^#define ASSERT ASSERT_ENABLED/#define ASSERT ASSERT_DISABLED/' "$ROOT/external/compact-pq/lazer/lazer.h" > "$F/lazer/lazer.h"
CINC="-I$F/lazer -I$F/lazer/src -I$DEPS/include"
gcc $CFLAGS $CINC -c "$F/lazer/build-native/lazer_amount_only.c" -o "$F/lazer_cheat.o"
gcc -O2 -I"$F/CompactPQ" $CINC -c "$F/CompactPQ/mixed_proof.c" -o "$F/mixed_cheat.o"
gcc -O2 -I"$ROOT/src/CompactPQ" -c "$H/forge.c" -o "$F/forge.o"
gcc -O2 -I"$ROOT/src/CompactPQ" -c "$H/verify_main.c" -o "$F/verify_main.o"
gcc -O2 -I"$ROOT/src/CompactPQ" -c "$H/lift_forge.c" -o "$F/lift_forge.o"
gcc -O2 -I"$ROOT/src/CompactPQ" -c "$H/bad_witness.c" -o "$F/bad_witness.o"
SHARED=$(ls "$B"/*.o | grep -v -e '/lazer.o$' -e '/mixed_proof.o$' -e '/harness.o$')
LIBS="-L$DEPS/lib -Wl,-rpath,$DEPS/lib -lgmp -lmpfr -lcrypto -lm -lpthread"
g++ "$F/forge.o" "$F/mixed_cheat.o" "$F/lazer_cheat.o" $SHARED $LIBS -o "$F/forge"
g++ "$F/verify_main.o" "$B/mixed_proof.o" "$B/lazer.o" $SHARED $LIBS -o "$F/verify"
g++ "$F/lift_forge.o" "$F/mixed_cheat.o" "$F/lazer_cheat.o" $SHARED $LIBS -o "$F/lift_forge"
g++ "$F/bad_witness.o" "$F/mixed_cheat.o" "$F/lazer_cheat.o" $SHARED $LIBS -o "$F/bad_witness"
BZ4=$(sed -n 's/.*_shape2_param_Bz4_limbs\[\] = {\([0-9]*\)UL}.*/\1/p' "$ROOT/src/CompactPQ/shape2_param.h")
cd "$F"
# Pass 1: false witness, honest-but-huge z4; the prove itself fails (capacity), only the V/z4 dump is used.
CPQ_CHEAT=1 CPQ_CHEAT_DUMP=d1.txt ./forge s1.bin p1.bin >/dev/null 2>&1 || true
[ -s d1.txt ] || { echo "FAIL: forgery pass 1 produced no V dump"; exit 1; }
python3 "$H/solve_z4.py" d1.txt z4.txt "$BZ4" 14 | sed 's/^/forgery: /'
# Pass 2: same coins, z4 <- short z4'.
CPQ_CHEAT=1 CPQ_CHEAT_DUMP=d2.txt CPQ_CHEAT_Z4=z4.txt ./forge s.bin p.bin 2>/dev/null | sed 's/^/forgery: /'
[ -s p.bin ] || { echo "FAIL: forgery pass 2 produced no proof"; exit 1; }
if [ "$(head -7 d1.txt | cksum)" = "$(head -7 d2.txt | cksum)" ]; then
  echo "FAIL: V unchanged after the z4 swap -- z4 is not bound into the transcript (N1 regression)"; exit 1
fi
out=$(./verify s.bin p.bin 2>&1) && { echo "FAIL: stock verifier ACCEPTED the forged mint: $out"; exit 1; }
case "$out" in
  *REJECT*) echo "forgery negative: $out (V changed after the z4 swap)";;
  *) echo "FAIL: forgery judge did not run cleanly: $out"; exit 1;;
esac

# Lift-gap negative (independent review F1, 2026-11-27). Shift one coefficient
# of one output commitment by q mod p (2564 for every tier modulus) and prove
# with the original opening. Before the derived Bprime (2026-11-29) the stock
# verifier ACCEPTED this at tier34 (32 outputs). Control: delta 0 must accept,
# so a REJECT below means the lift holds, not that the driver is broken.
CPQ_CHEAT=1 ./lift_forge 0 0 2 32 ls0.bin lp0.bin | sed 's/^/forgery: /'
out=$(./verify ls0.bin lp0.bin 2>&1) || { echo "FAIL: lift control (honest tier34) rejected: $out"; exit 1; }
for outs in 32 16 8; do
  for delta in 2564 -2564; do
    rm -f ls.bin lp.bin
    if CPQ_CHEAT=1 ./lift_forge $delta 0 2 $outs ls.bin lp.bin | sed 's/^/forgery: /'; [ -s lp.bin ]; then
      out=$(./verify ls.bin lp.bin 2>&1) && { echo "FAIL: stock verifier ACCEPTED a wrong opening (2-in/$outs-out, delta $delta): $out"; exit 1; }
      case "$out" in *REJECT*) :;; *) echo "FAIL: lift judge did not run cleanly: $out"; exit 1;; esac
    fi
  done
done
echo "lift negative: wrong commitment openings rejected at tier34/18/10 (control accepts)"

# z3 variant of the N1 negative: perturbing z3 after it is computed must change
# the combiner V (z3 bound into the transcript) and the proof must be rejected.
CPQ_CHEAT=1 CPQ_CHEAT_DUMP=z3a.txt ./lift_forge 0 0 2 2 za.bin zpa.bin >/dev/null
CPQ_CHEAT=1 CPQ_CHEAT_Z3=1 CPQ_CHEAT_DUMP=z3b.txt ./lift_forge 0 0 2 2 zb.bin zpb.bin 2>/dev/null >/dev/null
[ -s z3a.txt ] && [ -s z3b.txt ] || { echo "FAIL: z3 negative produced no V dumps"; exit 1; }
if [ "$(head -7 z3a.txt | cksum)" = "$(head -7 z3b.txt | cksum)" ]; then
  echo "FAIL: V unchanged after a z3 change -- z3 is not bound into the transcript"; exit 1
fi
./verify za.bin zpa.bin >/dev/null || { echo "FAIL: z3 control (honest) rejected"; exit 1; }
out=$(./verify zb.bin zpb.bin 2>&1) && { echo "FAIL: stock verifier ACCEPTED a proof with a perturbed z3: $out"; exit 1; }
echo "z3 negative: V changed after the z3 change and the proof is rejected"

# Bad-witness negatives: the cheating prover proves invalid witnesses; the
# stock verifier must reject every proof it manages to produce.
for outs in 2 4; do
  rm -f bs.bin bp.bin
  CPQ_CHEAT=1 ./bad_witness honest $outs bs.bin bp.bin | sed 's/^/forgery: /'
  ./verify bs.bin bp.bin >/dev/null || { echo "FAIL: bad-witness control (honest, $outs outputs) rejected"; exit 1; }
  for mode in unbalanced overnorm wrongopen; do
    rm -f bs.bin bp.bin
    if CPQ_CHEAT=1 ./bad_witness $mode $outs bs.bin bp.bin | sed 's/^/forgery: /'; [ -s bp.bin ]; then
      out=$(./verify bs.bin bp.bin 2>&1) && { echo "FAIL: stock verifier ACCEPTED a $mode witness ($outs outputs): $out"; exit 1; }
      case "$out" in *REJECT*) :;; *) echo "FAIL: bad-witness judge did not run cleanly: $out"; exit 1;; esac
    fi
  done
done
echo "bad-witness negatives: unbalanced, over-norm and wrong-opening witnesses rejected (native and tier6)"
