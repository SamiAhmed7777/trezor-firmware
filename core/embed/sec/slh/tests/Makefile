# Host test of the hash backends, the HASH peripheral backend on a mock,
# and the WOTS leaf against vendored sphincsplus:
#   make -C core/embed/sec/slh/tests PYTHON=.venv/bin/python
ROOT := ../../../../..
CRYPTO := $(ROOT)/crypto
REF := $(ROOT)/vendor/sphincsplus/ref
SRCS := ../slh_hash.c ../slh_hash_sha2.c ../slh_hash_keccak.c \
	../slh_wots.c ../stm32u5/slh_hash_sha2_hw.c ../bench/slh_bench.c \
	test_slh_hash.c mock_state.c \
	$(CRYPTO)/sha2.c $(CRYPTO)/sha3.c $(CRYPTO)/memzero.c
REF_SRCS := ref_leaf.c $(REF)/address.c $(REF)/hash_sha2.c $(REF)/sha2.c \
	$(REF)/thash_sha2_simple.c $(REF)/utils.c $(REF)/utilsx1.c \
	$(REF)/wots.c $(REF)/wotsx1.c
CFLAGS := -std=gnu11 -O2 -Wall -Wextra -Werror -I../inc -I.. -I. \
	-I$(CRYPTO) -DSLH_HASH_SHA2_HW=1 -DSLH_HW_MOCK
REF_CFLAGS := -std=gnu11 -O2 -I$(REF) -DPARAMS=sphincs-sha2-128s
SIGN_SRCS := $(filter-out test_slh_hash.c,$(SRCS)) ../slh_sign.c \
	test_slh_sign.c $(CRYPTO)/hmac.c $(CRYPTO)/options.h
SIGN_REF_SRCS := ref_sign.c $(REF)/address.c $(REF)/fors.c \
	$(REF)/hash_sha2.c $(REF)/merkle.c $(REF)/sha2.c $(REF)/sign.c \
	$(REF)/thash_sha2_simple.c $(REF)/utils.c $(REF)/utilsx1.c \
	$(REF)/wots.c $(REF)/wotsx1.c
PYTHON ?= python3

test: test_slh_hash test_slh_sign test_secure_bench profiles
	./test_slh_hash | $(PYTHON) check_slh_hash.py
	./test_slh_sign
	./test_secure_bench

ref_sign.o: $(SIGN_REF_SRCS)
	$(CC) $(REF_CFLAGS) -r -nostdlib -o $@ $(SIGN_REF_SRCS)

test_slh_sign: $(SIGN_SRCS) ref_sign.o ../inc/sec/slh_sign.h
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$(SIGN_SRCS)) ref_sign.o

ref.o: $(REF_SRCS)
	$(CC) $(REF_CFLAGS) -r -nostdlib -o $@ $(REF_SRCS)

test_slh_hash: $(SRCS) ref.o ../inc/sec/slh_hash.h ../inc/sec/slh_bench.h slh_hw_mock.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) ref.o

# The benchmark app's secure entry point; `vectors` regenerates its known
# answers (bench/slh_secure_bench_vectors.h).
SECURE_SRCS := $(filter-out test_slh_sign.c,$(filter %.c,$(SIGN_SRCS))) \
	../bench/slh_secure_bench.c test_secure_bench.c

test_secure_bench: $(SECURE_SRCS) ../inc/sec/slh_secure_bench.h \
		../bench/slh_secure_bench_vectors.h
	$(CC) $(CFLAGS) -o $@ $(SECURE_SRCS)

vectors: test_secure_bench
	./test_secure_bench gen

# The secure entry point under the smaller profiles (slh_config.h): MIN as
# secmon builds it (HASH peripheral only), NO_128F as the kernel does.
test_secure_bench_min: $(SECURE_SRCS)
	$(CC) $(CFLAGS) -DSLH_PROFILE_MIN -o $@ $(filter-out ../slh_hash_keccak.c,$(SECURE_SRCS))

test_secure_bench_no128f: $(SECURE_SRCS)
	$(CC) $(CFLAGS) -DSLH_PROFILE_NO_128F -o $@ $(SECURE_SRCS)

profiles: test_secure_bench_min test_secure_bench_no128f
	./test_secure_bench_min
	./test_secure_bench_no128f

# Official FIPS 205 vectors: ACVP_DIR holds keyGen.json, sigGen.json and
# sigVer.json from usnistgov/ACVP-Server gen-val/json-files/SLH-DSA-*-FIPS205
# (internalProjection.json).
ACVP_SRCS := $(filter-out test_slh_sign.c,$(filter %.c,$(SIGN_SRCS))) test_slh_acvp.c

acvp: test_slh_acvp
	$(PYTHON) acvp_vectors.py $(ACVP_DIR) > acvp_vectors.txt
	./test_slh_acvp acvp_vectors.txt

test_slh_acvp: $(ACVP_SRCS) ../inc/sec/slh_sign.h
	$(CC) $(CFLAGS) -o $@ $(ACVP_SRCS)

clean:
	rm -f test_slh_hash test_slh_sign test_slh_acvp test_secure_bench test_secure_bench_min test_secure_bench_no128f acvp_vectors.txt ref.o ref_sign.o

.PHONY: test acvp vectors profiles clean
