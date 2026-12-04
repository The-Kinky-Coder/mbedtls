# TF-PSA-Crypto upstream delta for the PQC work

Phase 0.5 of `pqc-esp32s3-plan.md`: what was taken from upstream TF-PSA-Crypto, and how.
`tf-psa-crypto/` in this fork is upstream `v1.1.1` (`a0632be`) plus 16 Espressif-modified files
and Espressif additions. The import source is `v1.3.0` (`1161f3f`). Upstream changed 120 files
between the two tags; only the PQC-related changes are taken. A full 1.3 bump is an ESP-IDF
release decision.

## Taken whole from v1.3.0

Each of these was untouched upstream `v1.1.1` in this fork (blob-identical) or is new, so
replacing it loses nothing:

- `core/tf_psa_crypto_check_config.h`
- `dispatch/psa_crypto_driver_wrappers_no_static.h`
- `drivers/pqcp/include/tf-psa-crypto/private/crypto_struct_pqcp.h`
- `drivers/pqcp/include/tf-psa-crypto/private/mldsa.h`
- `drivers/pqcp/src/fips202_psa.h`
- `drivers/pqcp/src/pqcp-config.h`
- `drivers/pqcp/src/pqcp_buffer_alloc.c`
- `drivers/pqcp/src/pqcp_buffer_alloc.h`
- `drivers/pqcp/src/psa_crypto_mldsa.c`
- `drivers/pqcp/src/psa_crypto_mldsa.h`
- `drivers/pqcp/src/wrap_mldsa_native.c`
- `include/mbedtls/constant_time.h`
- `include/psa/crypto.h`
- `include/psa/crypto_struct.h`
- `include/tf-psa-crypto/private/crypto_adjust_config_dependencies.h`
- `platform/threading.c`
- `platform/threading_internal.h`
- `scripts/config.py`
- `scripts/data_files/driver_jsons/pqcp_driver.json`
- `scripts/maintainer/generate_mldsa_tests.py`
- `tests/scripts/components-pqcp.sh`
- `tests/suites/test_suite_dispatch_transparent.dilithium_py.data`
- `tests/suites/test_suite_dispatch_transparent.function`
- `tests/suites/test_suite_dispatch_transparent.generate_rsa.data`
- `tests/suites/test_suite_dispatch_transparent.key.data`
- `tests/suites/test_suite_dispatch_transparent.mldsa_multipart.data`
- `tests/suites/test_suite_dispatch_transparent.sign.data`
- `tests/suites/test_suite_pqcp_mldsa.function`
- `tests/suites/test_suite_pqcp_mldsa.misc.data`
- `tests/suites/test_suite_psa_crypto_mldsa.dilithium_py.data`
- `tests/suites/test_suite_psa_crypto_mldsa.function`
- `tests/suites/test_suite_psa_crypto_mldsa.misc.data`
- `tests/suites/test_suite_psa_crypto_mldsa.multipart.data`
- `tests/suites/test_suite_psa_crypto_mldsa.poison.data`
- `utilities/constant_time_impl.h`
- `utilities/constant_time_internal.h`
- `tests/suites/test_suite_psa_crypto_metadata.experimental.data` (new)

`drivers/pqcp/mldsa-native/` is unchanged: both tags pin `Mbed-TLS/mldsa-native` at `5772b4f`.

## Three-way merged (fork changes kept)

- `include/psa/crypto_driver_contexts_composites.h`: clean.
- `scripts/data_files/driver_templates/psa_crypto_driver_wrappers.h.jinja` and
  `..._no_static.c.jinja`: clean. All ESP dispatch lines of the generated files survive (350 in
  the header, 17 in the `.c`, checked line by line after regeneration).
- `scripts/data_files/driver_jsons/driverlist.json`: conflict; upstream order taken
  (p256, pqcp, test transparent, test opaque).

The ESP driver IDs in the header template were literal numbers. With `pqcp` in the list they
collided with `MBEDTLS_TEST_OPAQUE_DRIVER_ID` (both 5), so they are now computed from the list
length (`{{ drivers|length + n }}`): ESP IDs are 6–15.

## PQC hunks only

The rest of each file stays at `v1.1.1`:

- `include/psa/crypto_config.h`: ML-DSA option docs, `TF_PSA_CRYPTO_PQCP_OWN_SHAKE`,
  `_BUFFER_ALLOC`, `_ALLOC_BUFFER_SIZE`. Left out: AES ROM-table comment,
  `MBEDTLS_PK_DECRYPT_MAX_ITERATIONS` (PKCS#5 fix).
- `include/psa/crypto_extra.h`: `PSA_CUSTOM_KEY_FLAG_EXPAND` only. Left out: removal of the
  experimental DSA macros, PAKE macro parenthesisation, doxygen group moves.
- `scripts/data_files/config-options-current.txt`: the three PQCP options.
- `tests/suites/test_suite_psa_crypto_metadata.function`, `test_suite_psa_crypto.data`,
  `test_suite_psa_crypto.function`, `test_suite_config.crypto_combinations.data`,
  `tests/CMakeLists.txt`, `tests/scripts/components-configuration.sh`: ML-DSA cases only.

## Left out

- Security and maintenance fixes unrelated to PQC (AES, bignum, ECDSA, GCM, cipher, p256-m,
  `psa_key_agreement` zeroization, PEM, PK, ITS, build system, release tooling). These come
  with the ESP-IDF 1.3 bump.
- `tests/scripts/components-configuration-crypto.sh` (29 PQC lines among 595 changed): only
  used by `all.sh`, revisit when CI runs `all.sh` components.
- Framework submodule move (`dde0c4a` → `ced3149`): not needed; the imported suites build and
  pass against the vendored framework.

## Test harness notes

The fork's `tf-psa-crypto/` does not build standalone as committed. Host test builds (WSL,
Ubuntu 24.04, gcc 13, CMake 3.28) need two local-only changes:
- `add_subdirectory(framework)`, commented out by Espressif in `tf-psa-crypto/CMakeLists.txt`,
  re-enabled.
- `mbedtls/bignum.h` and `mbedtls/ecp.h` (included by the Espressif `bignum.c`/`ecp.c` changes,
  provided by ESP-IDF) shimmed to `mbedtls/private/*.h`.

Suites that write key files (`storage_format`, `psa_its`, `persistent_key`,
`slot_management`) race on files in the working directory under `ctest -j`; they must run
serially. The three `storage_format` "failures" seen on the unmodified tip with ML-DSA on were
this race.

## Status at end of 2026-12-04

Host results (`scripts/pqc_host_test.sh`, run in WSL Ubuntu 24.04):

| Config | Unmodified tip | After import |
|---|---|---|
| default | 126/126 | 133/133 |
| ML-DSA-87 on | 126/126 (serial storage) | 133/133 |
| full + ML-DSA-87, ASan | 24 failing of 126 | 24 failing of 133 |

The full-config failures (pk, pkparse, nist_kw, psa_crypto_hash, entropy, �) already happen on
the unmodified tip, so they are not from the import; likely the Espressif changes or the test
shims, not yet investigated. **Open:** under full + ASan the imported ML-DSA and dispatch suites
(`psa_crypto_mldsa.*`, `dispatch_transparent.*`) fail although they pass in the ML-DSA config.
Next steps, in order:

1. Run one failing ML-DSA suite under full + ASan and read the first failure
   (`~/pqc/imp2-full-asan/tf-psa-crypto/build/tests`).
2. Find why the full config fails on the unmodified tip.
3. ESP-IDF v6.1.1 esp32s3 build (Phase 0.5 exit); no IDF toolchain on this machine yet.
