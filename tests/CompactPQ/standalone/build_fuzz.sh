#!/bin/sh
# Build the coverage-guided verifier fuzz target (gcc, ASan+UBSan+sancov).
# Usage: DEPS=/path/to/gmp-mpfr-prefix ./build_fuzz.sh <repo-root> <out-dir>
set -e
SELF=$(cd "$(dirname "$0")" && pwd)
ROOT=${1:-$(cd "$SELF/../../.." && pwd)}
OUT=${2:-$(pwd)/fuzz-build}
DEPS=${DEPS:-/usr}
mkdir -p "$OUT"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fsanitize-coverage=trace-pc"
CFLAGS="-O2 -g -fno-strict-aliasing -fno-fast-math -ffp-contract=off -DTARGET=TARGET_AMD64 -maes -mavx2 $SAN"
INC="-I$ROOT/external/compact-pq/lazer -I$ROOT/external/compact-pq/lazer/src -I$DEPS/include"
gcc $CFLAGS $INC -c "$ROOT/external/compact-pq/lazer/build-native/lazer_amount_only.c" -o "$OUT/lazer.o"
cd "$OUT"
g++ $CFLAGS $INC -I"$ROOT/external/compact-pq/hexl/include" -I"$ROOT/external/compact-pq/hexl" \
  -c "$ROOT/external/compact-pq/lazer/src/hexl.cpp" "$ROOT"/external/compact-pq/hexl/eltwise/*.cpp \
     "$ROOT"/external/compact-pq/hexl/ntt/*.cpp "$ROOT/external/compact-pq/hexl/number-theory/number-theory.cpp"
gcc -O1 -g $SAN -I"$ROOT/src/CompactPQ" $INC -c "$ROOT/src/CompactPQ/mixed_proof.c" -o "$OUT/mixed_proof.o"
g++ -O1 -g $SAN -c "$ROOT/tests/CompactPQ/standalone/hash_shim.cpp" -o "$OUT/hash_shim.o"
# NOTE: the driver TU itself is compiled WITHOUT coverage instrumentation;
# __sanitizer_cov_trace_pc lives there and would recurse into itself.
gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"$ROOT/src/CompactPQ" -I"$ROOT/tests/CompactPQ/standalone" \
  -c "$SELF/cpq_fuzz.c" -o "$OUT/fuzz.o"
g++ "$OUT"/*.o -L"$DEPS/lib" -Wl,-rpath,"$DEPS/lib" $SAN -lgmp -lmpfr -lcrypto -lm -lpthread -o "$OUT/cpq_fuzz"
echo "built: $OUT/cpq_fuzz"
