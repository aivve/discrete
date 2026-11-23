#!/bin/sh
# Standalone qualification build for the Compact PQ amount layer (Linux).
# Needs: gcc/g++ >= 13.2, GMP + MPFR headers/libs, OpenSSL (hash shim only;
# production mixed_hash.cpp uses Core CryptoPQ, byte-identical SHA3-256).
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
"$B/cpq_harness" prove 1 "$B/p1.bin" && "$B/cpq_harness" verify 1 "$B/p1.bin" plain
"$B/cpq_harness" prove 2 "$B/p2.bin" && "$B/cpq_harness" verify 2 "$B/p2.bin" plain
"$B/cpq_harness" prove 3 "$B/p3.bin" && "$B/cpq_harness" verify 3 "$B/p3.bin" plain
"$B/cpq_harness" verify 1 "$B/p1.bin" tamper && exit 1 || echo "tamper rejected (expected)"
"$B/cpq_harness" verify 1 "$B/p1.bin" fee && exit 1 || echo "fee-change rejected (expected)"
