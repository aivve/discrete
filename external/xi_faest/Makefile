# Discrete xi-proof on the faest-ref core. Run ./build.sh first (builds faest-ref with meson).
FR ?= ../faest-ref
BD ?= build/faest-ref
BDCT ?= build/faest-ref-ct
ARCH ?= -march=native -mavx2 -mpclmul
COMMON = -std=c11 -D_GNU_SOURCE -DHAVE_CONFIG_H -DFAEST_FIELDS=FAEST_FIELDS_USE_AVX2 -DFAEST_STATIC \
         -DFAEST_EXPORT= -DNDEBUG -Wall -Wextra -I$(FR) -I$(FR)/sha3 -I$(FR)/sha3/opt64
# the build dir comes first: it holds faest-ref's generated config.h
CFLAGS = -O3 $(ARCH) -Isrc -I$(BD) $(COMMON)
LIBS = $(BD)/libfaest_no_random.a $(BD)/libfaest.a -lcrypto
SRC = src/keccak_ref.c src/xi_qs.c src/xi_impl.c src/xi_proof.c

all: test_xi xi_cli test_attack xi_dump
test_xi: test_xi.c $(SRC)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@
xi_cli: xi_cli.c $(SRC)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@
test_attack: test_attack.c $(SRC)
	$(CC) $(CFLAGS) -DXI_TEST_HOOKS $^ $(LIBS) -o $@
# writes faest-ref's vole_reconstruct output for the independent Python verifier
xi_dump: xi_cli.c $(SRC)
	$(CC) $(CFLAGS) -DXI_DUMP_HOOK $^ $(LIBS) -o $@
mk_cheat: pyverify/mk_cheat.c $(SRC)
	$(CC) $(CFLAGS) -DXI_TEST_HOOKS $^ $(LIBS) -o $@

# constant-time check under valgrind: needs the non-native build from ./build.sh ct
ct: ct_prove.c ct_faest_base.c $(SRC)
	$(CC) -O2 -g -mavx2 -mpclmul -maes -Isrc -I$(BDCT) $(COMMON) -DWITH_VALGRIND ct_prove.c $(SRC) \
	  $(BDCT)/libfaest_no_random.a $(BDCT)/libfaest.a -lcrypto -o ct_prove
	$(CC) -O2 -g -mavx2 -mpclmul -maes -Isrc -I$(BDCT) $(COMMON) -DWITH_VALGRIND ct_faest_base.c \
	  $(BDCT)/libfaest_no_random.a $(BDCT)/libfaest.a -lcrypto -o ct_faest_base
	valgrind --error-limit=no ./ct_prove
	valgrind --error-limit=no ./ct_faest_base

check: test_xi test_attack xi_cli xi_dump mk_cheat
	./test_xi
	./test_attack
	python3 pyverify/cross_check.py
	./mk_cheat > build/cheat.txt && python3 pyverify/cheat_check.py build/cheat.txt

clean:
	rm -f test_xi xi_cli test_attack xi_dump mk_cheat ct_prove ct_faest_base

.PHONY: all ct check clean
