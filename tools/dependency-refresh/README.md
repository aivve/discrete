# Pinned native dependency build

The regular CMake build uses the in-tree [LMDB 0.9.38](https://gitlab.com/openldap/openldap/-/tags/LMDB_0.9.38) sources from OpenLDAP revision `ddfd2e0c384b539ca9ee6734bacc99eb3539ce5e`. To upgrade an existing regular node, stop the old process completely, keep a backup of the data directory, and start the new regular binary with the same directory. Both versions use the same `data.mdb` format. LMDB updates its reader-lock format when it opens the environment with exclusive access.

This opt-in Linux x86-64 build stages an independent source tree and verifies each dependency archive against [sources.json](sources.json). The staged build enables Compact-PQ and links the pinned Boost and OpenSSL static libraries. It uses the separate LMDB 1.0.4 data format described below.

| Dependency | Version |
| --- | --- |
| [LMDB](https://gitlab.com/openldap/openldap/-/tags/LMDB_1.0.4) | 1.0.4 |
| [Boost](https://github.com/boostorg/boost/releases/tag/boost-1.93.0) | 1.93.0 |
| [OpenSSL](https://github.com/openssl/openssl/releases/tag/openssl-4.1.1) | 4.1.1 |
| [liboqs](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0) | 0.17.0 |
| MiniUPnPc | 2.3.5 |
| parallel-hashmap | 2.1.0 |
| GoogleTest | 1.18.0 |

The staged liboqs build retains the explicit ML-DSA-65 seed contract used for wallet recovery. It namespaces the AVX512VL SHA-3 symbols that would otherwise collide with static OpenSSL. The build retains the runtime CPU dispatch and the ML-KEM-768 and ML-DSA-65 algorithm selection. The host supplies the compiler, CMake, Ninja, Perl, make, GMP and MPFR.

## Build and test

Use Python 3.12 or later and a Linux x86-64 toolchain. Run these commands from this Git checkout. Choose a new build directory. Add `--archives DIRECTORY` to use already downloaded archives. The same SHA-256 checks apply in either case.

```sh
recipe=tools/dependency-refresh
work=/tmp/discrete-dependency-build
python3 "$recipe/prepare.py" "$work"
JOBS=8 bash "$recipe/build.sh" "$work"
ctest --test-dir "$work/build" --output-on-failure
```

## Upgrade by syncing from scratch

Stop the previous daemon. Create an empty data directory and start the new daemon there. This is the standard upgrade path for this build and requires no database conversion.

```sh
data_dir="$HOME/.Discrete-lmdb1"
mkdir -- "$data_dir" && "$work/build/src/discreted" --data-dir "$data_dir"
```

Give the node time to reach the expected tip before pointing wallet clients at it. Use the same network as before. Carry over any required network and RPC settings explicitly. Keep existing wallet files and the old data directory. To roll back, stop the new daemon and start the previous binary with its previous data directory. It can catch up from the tip stored there.

The in-tree LMDB and LMDB 1.0.4 use different data formats. If the new daemon is pointed at an incompatible database, it stops before salvage, rotation or rebuild and reports how to select a fresh directory.

### Optional offline conversion

A closed export can save the time and bandwidth of a full sync for operators with a large local history. Use the previous checkout's `mdb_dump -a` to export the closed environment. Use the staged 1.0.4 `mdb_load` to load the dump into an empty `blockchain.lmdb` directory under a separate data directory. Compare the named-table records and flags with a new dump before switching over. The newer loader can warn about the legacy `duplicates` keyword. Verify `dupsort` and `dupfixed` in the resulting dump. Keep the original directory for rollback.

The [storage check](check-storage.py) verifies startup in a fresh directory, refusal of an incompatible database without modifying it, and reopening a converted copy. It also reopens the preserved database using the previous binary. Run it in an isolated network namespace with loopback enabled. Its arguments are the old and new `discreted` binaries, the old and new `mdb_dump` binaries, and the new `mdb_load` binary.

## Wallet seed compatibility probe

Compile [check-oqs.c](check-oqs.c) against both Core builds. Set `old` and `new` to the `external/liboqs` directories under the respective CMake build directories. Perform the fixture check in a scratch directory. The deterministic RNG is confined to this synthetic test process.

```sh
cc -O2 -I"$old/include" "$recipe/check-oqs.c" "$old/lib/liboqs.a" -lpthread -lm -o oqs-old
cc -O2 -I"$new/include" "$recipe/check-oqs.c" "$new/lib/liboqs.a" -lpthread -lm -o oqs-new
./oqs-old generate old-fixtures.bin
./oqs-new generate new-fixtures.bin
./oqs-new verify old-fixtures.bin
./oqs-old verify new-fixtures.bin
cmp old-fixtures.bin new-fixtures.bin
```
