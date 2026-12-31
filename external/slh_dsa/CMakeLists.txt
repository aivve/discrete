# SLH-DSA-SHAKE-192s (FIPS 205), suite 0x0101 of the auth-resilience spec: the
# SINGLE rescue destination. Vendored, unmodified, from pq-code-package/slhdsa-c
# (ISC); see UPSTREAM.md. Only the SHAKE instantiation is built.
#
# The upstream Keccak helpers have generic names (sha3, shake, keccak_f1600).
# They are renamed here at compile time so they can never collide with another
# library in the same binary; the public header slh_dsa.h does not use them.

add_library(SlhDsa STATIC
  slh_dsa.c
  slh_shake.c
  sha3_api.c
  sha3_f1600.c)

target_include_directories(SlhDsa PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_compile_definitions(SlhDsa PRIVATE
  sha3=discrete_slh_sha3
  sha3_init=discrete_slh_sha3_init
  sha3_update=discrete_slh_sha3_update
  sha3_final=discrete_slh_sha3_final
  shake=discrete_slh_shake
  shake_out=discrete_slh_shake_out
  keccak_f1600=discrete_slh_keccak_f1600
  keccak_f1600_xor_bytes=discrete_slh_keccak_f1600_xor_bytes
  keccak_f1600_extract_bytes=discrete_slh_keccak_f1600_extract_bytes)

# Third-party code: keep the project's warning set (and -Werror) out of it.
if(MSVC)
  target_compile_options(SlhDsa PRIVATE /W0)
else()
  target_compile_options(SlhDsa PRIVATE -w)
endif()
set_target_properties(SlhDsa PROPERTIES POSITION_INDEPENDENT_CODE ON)
