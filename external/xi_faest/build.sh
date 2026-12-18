#!/bin/sh
# Builds the vendored faest-ref (meson + ninja) and the xi-proof binaries.
#   ./build.sh       native AVX2 build used for benchmarks and tests
#   ./build.sh ct    extra build without -march=native, for the valgrind constant-time check
set -e
cd "$(dirname "$0")"
if [ "$1" = "ct" ]; then
  meson setup build/faest-ref-ct ../faest-ref -Dfields=avx2 -Dmarch-native=disabled -Dbuildtype=release
  ninja -C build/faest-ref-ct libfaest_no_random.a libfaest.a
  make ct
  exit 0
fi
meson setup build/faest-ref ../faest-ref -Dfields=avx2 -Dmarch-native=enabled -Dbuildtype=release
ninja -C build/faest-ref libfaest_no_random.a libfaest.a
make all
