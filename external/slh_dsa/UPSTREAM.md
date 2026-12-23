# SLH-DSA (FIPS 205) — vendored

- Source: https://github.com/pq-code-package/slhdsa-c
- Commit: 4d41884ab277ad7511fdc54123744a565b79b9a1 (2026-12-06)
- License: ISC (see LICENSE; the upstream file also offers Apache-2.0 and MIT).
  Original code by Markku-Juhani O. Saarinen, donated to the slhdsa-c project.
- Used for: suite 0x0101 SLHDSA_SHAKE_192S, the SINGLE policy template (0x04)
  of DISCRETE-AUTH-SPEC-001.

## Files

Copied byte for byte, no local changes:

    LICENSE cbmc.h plat_local.h sha2_api.h sha3_api.c sha3_api.h sha3_f1600.c
    slh_adrs.h slh_dsa.c slh_dsa.h slh_param.h slh_shake.c slh_sys.h slh_var.h

`sha2_api.h` is needed only for a type in `slh_var.h`; the SHA-2 parameter
sets (`slh_sha2.c`, `sha2_*.c`) and the prehash interface are not built.

## Local build changes

Only `CMakeLists.txt` (ours). It renames the generic Keccak symbols with
`discrete_slh_` at compile time and silences warnings for this target.

## Checks

`tests/test_pq_slh_dsa.cpp` runs every SLH-DSA-SHAKE-192s case of the NIST ACVP
keyGen, sigGen (internal and pure external interfaces) and sigVer vectors
(usnistgov/ACVP-Server 3adf0837732eab0f801b387692b2db2166687208, extracted to
`tests/vectors/slh_dsa_shake_192s_acvp.json`, prehash groups left out).

## Updating

Copy the same files from a new upstream commit, update the commit above, and
run the ACVP test. Never edit the files in place.
