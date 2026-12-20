# The xi-proof library (auth-resilience RECOVERY path, suite 0x0102): the Discrete
# xi-proof on the vendored, unmodified faest-ref core (FAEST v3, EM-192f), both MIT.
#
# Built here directly, without faest-ref's meson build, so that every platform
# that builds the node gets the backend with no extra tools. config.h and the
# compiler flags repeat the checks of faest-ref's meson.build; parameters.h and
# the tables are checked in under generated/ (see regenerate.py).
#
# The field code is chosen at run time: the target's baseline (SSE2, NEON or
# portable C) is always built, and AVX2 is added on x86-64.

include(CheckCSourceCompiles)
include(CheckIncludeFile)
include(CheckSymbolExists)

option(DISCRETE_XI_BASELINE_ONLY "Build only the portable C field code of the xi-proof (slow; for testing)" OFF)

set(FR "${CMAKE_CURRENT_SOURCE_DIR}/../faest-ref")

# xi_check_flags(<variable> <flags for gcc/clang> <source>): like faest-ref, MSVC
# needs no flags for the intrinsics.
macro(xi_check_flags var flags source)
  if(MSVC)
    set(${var}_FLAGS "")
  else()
    set(${var}_FLAGS "${flags}")
  endif()
  set(CMAKE_REQUIRED_FLAGS "${${var}_FLAGS}")
  check_c_source_compiles("${source}" XI_${var})
  set(${var} ${XI_${var}})
  unset(CMAKE_REQUIRED_FLAGS)
endmacro()

# The project builds with -Werror, which would fail these small programs.
set(_xi_saved_c_flags "${CMAKE_C_FLAGS}")
if(NOT MSVC)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w")
endif()

xi_check_flags(HAVE_SSE2 "-msse2" "#include <emmintrin.h>
  int main(void) { __m128i v = _mm_setzero_si128(); return _mm_cvtsi128_si32(_mm_xor_si128(v, v)); }")
xi_check_flags(HAVE_AVX2 "-mavx2" "#include <immintrin.h>
  int main(void) { __m256i v = _mm256_setzero_si256();
    return _mm_cvtsi128_si32(_mm256_castsi256_si128(_mm256_xor_si256(v, v))); }")
xi_check_flags(HAVE_PCLMUL "-mpclmul -msse2" "#include <wmmintrin.h>
  int main(void) { __m128i v = _mm_setzero_si128(); return _mm_cvtsi128_si32(_mm_clmulepi64_si128(v, v, 0)); }")
xi_check_flags(HAVE_AESNI "-maes" "#include <wmmintrin.h>
  int main(void) { __m128i v = _mm_setzero_si128(); return _mm_cvtsi128_si32(_mm_aesenc_si128(v, v)); }")
xi_check_flags(HAVE_VAES "-mvaes -maes -mavx2" "#include <immintrin.h>
  int main(void) { __m256i s = _mm256_setzero_si256();
    return _mm_cvtsi128_si32(_mm256_castsi256_si128(_mm256_aesenc_epi128(s, s))); }")
xi_check_flags(HAVE_MM_LOADU_SI64 "-msse2" "#include <immintrin.h>
  int main(void) { long long v = 0; return _mm_cvtsi128_si32(_mm_loadu_si64(&v)); }")
xi_check_flags(HAVE_MM_CVTSI128_SI64 "-msse2" "#include <emmintrin.h>
  int main(void) { return (int)_mm_cvtsi128_si64(_mm_setr_epi32(1, 2, 3, 4)); }")
set(_xi_arm_header "
  #if defined(_MSC_VER) && !defined(__clang__)
  #include <arm64_neon.h>
  #else
  #include <arm_neon.h>
  #endif
  #if !defined(__aarch64__) && !defined(_M_ARM64) && !defined(_M_ARM64EC)
  #error 64-bit ARM only
  #endif")
xi_check_flags(HAVE_NEON "" "${_xi_arm_header}
  int main(void) { uint16x8_t v = vdupq_n_u16(1); return vgetq_lane_u16(vshrq_n_u16(v, 1), 0); }")
xi_check_flags(HAVE_ARM_AES "-march=armv8-a+crypto" "${_xi_arm_header}
  int main(void) { return vgetq_lane_u8(vaesmcq_u8(vaeseq_u8(vdupq_n_u8(0), vdupq_n_u8(0))), 0); }")
set(HAVE_STDATOMIC FALSE)
if(NOT WIN32)
  check_c_source_compiles("#include <stdatomic.h>
    static atomic_uint a;
    int main(void) { atomic_store_explicit(&a, 1u, memory_order_relaxed);
      return (int)atomic_load_explicit(&a, memory_order_relaxed) - 1; }" XI_HAVE_STDATOMIC)
  set(HAVE_STDATOMIC ${XI_HAVE_STDATOMIC})
endif()

foreach(h asm/hwcap.h sys/random.h sys/auxv.h)
  string(TOUPPER "HAVE_${h}" v)
  string(REGEX REPLACE "[/.]" "_" v "${v}")
  check_include_file(${h} XI_${v})
  set(${v} ${XI_${v}})
endforeach()

set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
foreach(s "aligned_alloc stdlib.h" "posix_memalign stdlib.h" "memalign malloc.h"
          "arc4random_buf stdlib.h" "explicit_bzero string.h" "memset_explicit string.h"
          "timingsafe_bcmp string.h" "mempcpy string.h")
  separate_arguments(s)
  list(GET s 0 f)
  list(GET s 1 h)
  string(TOUPPER "HAVE_${f}" v)
  check_symbol_exists(${f} ${h} XI_${v})
  set(${v} ${XI_${v}})
endforeach()
if(HAVE_SYS_RANDOM_H)
  check_symbol_exists(getrandom sys/random.h XI_HAVE_GETRANDOM)
  set(HAVE_GETRANDOM ${XI_HAVE_GETRANDOM})
endif()
unset(CMAKE_REQUIRED_DEFINITIONS)
set(CMAKE_C_FLAGS "${_xi_saved_c_flags}")

# The CNG calls used for AES need the Windows 7 headers, all of them. This
# changes the flags for this directory only.
if(WIN32)
  string(REPLACE "/D_WIN32_WINNT=0x0600" "/D_WIN32_WINNT=0x0601" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
  string(REGEX REPLACE "[/-]DWIN32_LEAN_AND_MEAN" "" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
endif()

configure_file(config.h.in "${CMAKE_CURRENT_BINARY_DIR}/config.h")

# The first entries need a run-time check; the last one is the target's baseline.
if(DISCRETE_XI_BASELINE_ONLY)
  set(backends u64)
elseif(HAVE_SSE2 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(backends sse2)
  if(HAVE_AVX2 AND HAVE_PCLMUL)
    list(INSERT backends 0 avx2)
  endif()
elseif(HAVE_NEON)
  set(backends neon)
else()
  set(backends u64)
endif()
# Test builds also carry the portable C code, so that every platform checks its
# field code against it.
if(BUILD_TESTS AND NOT "u64" IN_LIST backends)
  list(APPEND backends u64)
endif()
set(avx2_FLAGS "${HAVE_AVX2_FLAGS} ${HAVE_PCLMUL_FLAGS}")
set(sse2_FLAGS "${HAVE_SSE2_FLAGS}")
set(neon_FLAGS "")
set(u64_FLAGS "")

set(includes "${CMAKE_CURRENT_BINARY_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/generated" "${FR}" "${FR}/sha3")
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  list(APPEND includes "${FR}/sha3/opt64")
  set(keccak "${FR}/sha3/opt64/KeccakP-1600-opt64.c")
else()
  list(APPEND includes "${FR}/sha3/plain32")
  set(keccak "${FR}/sha3/plain32/KeccakP-1600-inplace32BI.c")
endif()
set(defines HAVE_CONFIG_H FAEST_STATIC FAEST_EXPORT= FAEST_RUNTIME_FIELDS XI_RUNTIME_FIELDS)

function(xi_setup target)
  target_include_directories(${target} PRIVATE ${includes})
  target_compile_definitions(${target} PRIVATE ${defines})
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON)
  # Vendored code: its own warnings are not ours to fix.
  target_compile_options(${target} PRIVATE $<IF:$<C_COMPILER_ID:MSVC>,/w,-w>)
endfunction()

set(objects "")
foreach(b ${backends})
  add_library(XiFaest_${b} OBJECT
    "${FR}/fields.c" "${FR}/fields_${b}.c" "${FR}/leaf_hash.c" "${FR}/universal_hashing.c"
    "${FR}/vole_hash.c" src/xi_qs.c src/xi_backend.c)
  xi_setup(XiFaest_${b})
  string(TOUPPER ${b} B)
  target_compile_definitions(XiFaest_${b} PRIVATE FAEST_FIELD_BACKEND=${b}
    FAEST_FIELDS=FAEST_FIELDS_USE_${B})
  separate_arguments(flags UNIX_COMMAND "${${b}_FLAGS}")
  target_compile_options(XiFaest_${b} PRIVATE ${flags})
  list(APPEND objects $<TARGET_OBJECTS:XiFaest_${b}>)
  list(APPEND defines XI_HAVE_${B})
endforeach()

add_library(XiFaest STATIC ${objects}
  "${FR}/aes.c" "${FR}/bavc.c" "${FR}/cpu.c" "${FR}/fields_bf2.c" "${FR}/fields_bf64.c"
  "${FR}/fields_bf8.c" "${FR}/fields_constants.c" "${FR}/random_oracle.c" "${FR}/randomness.c"
  "${FR}/utils.c" "${FR}/vole.c" "${FR}/compat_aligned_alloc.c" "${FR}/compat_explicit_bzero.c"
  "${FR}/compat_mempcpy.c" "${FR}/compat_timingsafe_bcmp.c"
  "${FR}/sha3/KeccakHash.c" "${FR}/sha3/KeccakSponge.c" "${keccak}"
  src/keccak_ref.c src/xi_dispatch.c src/xi_impl.c src/xi_instances.c src/xi_proof.c)
xi_setup(XiFaest)
target_include_directories(XiFaest PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
if(WIN32)
  target_link_libraries(XiFaest PUBLIC bcrypt)
endif()

string(REPLACE ";" ", " _xi_names "${backends}")
message(STATUS "xi-proof backend: faest-ref EM-192f, field code: ${_xi_names}")
