# Native Windows build

The qualified configuration uses x64 **clang-cl for both C and C++**, targeting
the MSVC ABI. MSVC `cl.exe` still builds the existing Core and GUI when
`BUILD_COMPACT_PQ=OFF`; it cannot compile the LaZer C translation unit, which
uses C variable-length arrays and 128-bit integer arithmetic.

The Windows qualification used LLVM 22.1.8, Visual Studio 2022 Build Tools
14.44.35207, Boost 1.86.0 built for vc143, GMP 6.3.0, MPFR 4.2.2 with thread
local storage, and Qt 6.9.2's msvc2022_64 build. The GUI uses the dynamic CRT
required by Qt; standalone Core uses its existing static-CRT configuration.
The CMake targets select the appropriate Boost libraries explicitly when
clang-cl is used. The compiler-rt subset is unmodified LLVM source pinned
in `compiler-rt/upstream.json`, with its original license.

Use the official Windows CMake distribution for Ninja builds of the GUI:
it supplies `cmcldeps.exe`, needed by the Windows resource compiler. A
MinGW-packaged CMake without that helper can compile Core yet fail on the
GUI's `.rc` resource. Keep the build directory short enough for the native
archiver and resource tools.

GMP and MPFR must have matching headers, 64-bit GMP limbs and native Windows
DLLs. The qualification used signed MSYS2 **clang64/UCRT** packages, without
an MSYS or Cygwin runtime dependency. A private dependency prefix contained
only `gmp.h` and `mpfr.h` under `include`, the two DLLs under `bin`, and MSVC
import libraries under `lib`. Do not put an entire MinGW include directory
ahead of the Windows SDK headers. The DLLs must be discoverable when running
the test executables; do not substitute an unqualified DLL with the same name.

From an x64 Visual Studio developer shell, with clang-cl, Ninja and the
official CMake on PATH, the essential Core options are:

```powershell
cmake -S . -B build-win -G Ninja `
  -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl `
  -DCMAKE_C_COMPILER_TARGET=x86_64-pc-windows-msvc `
  -DCMAKE_CXX_COMPILER_TARGET=x86_64-pc-windows-msvc `
  -DCMAKE_BUILD_TYPE=Release -DARCH=default `
  -DBUILD_TESTS=ON -DBUILD_COMPACT_PQ=ON -DBUILD_SHARED_LIBS=OFF `
  -DDISCRETE_BOOST_PREFER_MODULE=ON -DBoost_NO_BOOST_CMAKE=ON `
  -DBoost_COMPILER=-vc143 -DCMAKE_LINKER_TYPE=LLD `
  -DCOMPACT_PQ_GMP_ROOT=C:/deps/compact-pq `
  -DCOMPACT_PQ_MPFR_ROOT=C:/deps/compact-pq
cmake --build build-win --target CompactPqCoreTests CompactPqChainTests CompactPqPaymentProofTests
ctest --test-dir build-win --output-on-failure -R '^compact-pq-(core|chain|payment-proof)$'
```

Also supply the machine's Boost and OpenSSL prefixes, and explicit GMP/MPFR
library paths if more than one ABI is installed. The DLL import libraries
used in qualification were `libgmp-10.dll.lib` and `libmpfr-6.dll.lib`, made
from the corresponding DLL export lists using the MSVC library manager.
`windows-dependencies.json` pins the signed package URLs and the tested header
and DLL hashes. After verifying and extracting those packages, the bundled
`prepare_windows_deps.py` checks the four file hashes and creates a new private
prefix plus import libraries. It never overwrites an existing destination:

```powershell
python external/compact-pq/prepare_windows_deps.py `
  --gmp-prefix C:/extracted-gmp/clang64 `
  --mpfr-prefix C:/extracted-mpfr/clang64 `
  --output C:/deps/compact-pq
```

For GUI builds, use the companion wallet patch and this exact Core source
under its `cryptonote` directory. Set `BUILD_TESTING=ON`, `BUILD_COMPACT_PQ=ON`
and the Qt prefix. In Windows offscreen UI tests, set `QT_QPA_FONTDIR` to
the installed Windows Fonts directory. The confidential UI test checks
Latin and Ukrainian glyph support before exercising its controls.

The default portable LaZer backend is the qualified Windows configuration.
The separate `COMPACT_PQ_ACCELERATED` switch and Windows sanitizer builds
are not qualified by these results. Fixed proof vectors, ordinary Core and
GUI lifecycle tests, and abrupt test-process exit tests establish their
stated implementation properties. They do not establish quantum knowledge
soundness of the complete proof composition or authorize network activation.
