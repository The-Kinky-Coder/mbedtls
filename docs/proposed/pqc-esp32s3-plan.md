# Plan: Independent post-quantum implementation for ESP32-S3 (wolfSSL-PQC feature parity)

Status: DRAFT v3 · Date: 2026-12-03 · Target base: fork branch **`kct-idf-v6.1.1`** (`ce3f348`,
Mbed TLS 4.1.1 / TF-PSA-Crypto 1.1.1) for ESP-IDF **v6.1.1**

Changes v2→v3: retargeted to `kct-idf-v6.1.1`; accounted for the existing `feature/pqc_support`
prototype and for upstream TF-PSA-Crypto 1.3.0's ML-DSA driver (new Phase 0.5, Phase 2 re-scoped);
TLS 1.3 redesign rewritten against the real functions (the TLS 1.2-only `premaster` reference
was wrong); multi-key-share client added; constant-time testing made feasible; PSRAM policy
closed; parity gaps listed; PSA baseline moved to Crypto API 1.5; budgets corrected for seed
expansion; housekeeping (SBOM, licences) added.

## 0. Scope, provenance model, decisions

**Goal:** give the ESP-IDF v6.1.1 Mbed TLS fork the post-quantum *capabilities* wolfSSL ships,
with zero wolfSSL-derived content.

**Why:** wolfSSL is GPLv3 from 5.8.2 (July 2025; 5.8.4+ adds a named-project GPLv2 exception list
that does not cover ESP-IDF), commercial otherwise. This repo is `Apache-2.0 OR
GPL-2.0-or-later`; wolfSSL-derived code would impose GPLv3 on every product linking it.

**D1 (owner, before Phase 0.5):**

| Option | What we write | Crypto risk | Effort |
|---|---|---|---|
| **A (recommended)** Integrate permissively licensed PQCP code (`mlkem-native`, `mldsa-native`: Apache-2.0 OR ISC OR MIT, C90, CBMC memory-safety proofs) and upstream TF-PSA-Crypto's ML-DSA driver (same licence as this repo); write glue, PSA, pk, X.509, TLS, platform code; hash-based schemes from spec | Low | ≈ 38–48 engineer-weeks total (table §4) |
| B | Every primitive from FIPS text | High | A + ≥ 30 engineer-weeks + external side-channel review (unknown cost) |

All effort figures are my estimates for one engineer who knows Mbed TLS internals; re-baseline
after Phase 2. With A no wolfSSL input exists anywhere, so this is an
**independent-implementation policy**, not a two-team clean room.

**D2 (owner, before Phase 4):** the `feature/pqc_support` prototype (§1.1) is **superseded**,
not extended; its tests and wire-format knowledge are harvested.

## 1. Verified starting point

### 1.0 This tree (`kct-idf-v6.1.1`)
| Item | State | Evidence |
|---|---|---|
| ML-DSA | `mldsa-native` vendored, 15-line stub driver, only level 87 instantiated; experimental `TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED`, `..._87_ENABLED` | `tf-psa-crypto/drivers/pqcp/src/*`, `include/psa/crypto_config.h:2013-2045` |
| mldsa-native config | `MLD_CONFIG_NO_RANDOMIZED_API` set; `REDUCE_RAM` and `CUSTOM_ALLOC_FREE` exist, both **[EXPERIMENTAL]**; `SERIAL_FIPS202_ONLY` exists; no restartable/yield API | `pqcp-config.h:61`, `mldsa_native_config.h:445,635,681` |
| ML-KEM, PSA PQC IDs, `psa_encapsulate` | Absent | grep `tf-psa-crypto/include` |
| SHAKE | `mbedtls_sha3_finish` callable repeatedly for SHAKE | `drivers/builtin/include/mbedtls/private/sha3.h:125-127` |
| LMS | `extras/lms.c`, `lmots.c`; sign behind `MBEDTLS_LMS_PRIVATE` | `crypto_config.h:762-785` |
| pk | `extras/pk.c, pk_wrap.c, pkparse.c, pkwrite.c` – no PQ types | |
| TLS 1.3 key exchange | one `xxdh_psa_privkey`, `xxdh_psa_peerkey[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE]` (`library/ssl_misc.h:757-762`); shared secret computed in key schedule into a heap buffer via `psa_raw_key_agreement` (`ssl_tls13_keys.c:1423-1501`); client knows only ECDHE/FFDH (`ssl_tls13_client.c:183-305`) and sends **one** key share (`:300`) | |
| ESP hooks | `core/psa_crypto_driver_wrappers.h:51-110`; drivers in ESP-IDF `components/mbedtls/port/psa_driver/` | |
| Note | my working branch carried one extra commit (`f5c9188`, esp_ecdsa sign_hash hooks) not on `kct-idf-v6.1.1`; no PQ-relevant difference | `git diff origin/kct-idf-v6.1.1 f5c9188` |

### 1.1 Existing prototype `origin/feature/pqc_support` (`3deef6a`, Espressif author, 2026-06-19)
Client-side X25519MLKEM768 + ML-DSA-65 auth, 24 files / +792 lines, **via liboqs** (MIT),
outside PSA (raw `mlkem_sk` in handshake struct), cites draft-ecdhe-mlkem-04,
`MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_GROUP_X25519MLKEM768` **enabled by default** and needs liboqs
linked. Not reused as code because: extra third-party dependency not in ESP-IDF, secrets outside
PSA key store, client-only, default-on. Harvest: its test certificates/interop setup and the
author's notes. Its author's provenance attestation is collected in Phase 0 like everyone else's.

### 1.2 Upstream and ecosystem (checked 2026-12-03)
- **TF-PSA-Crypto 1.3.0 (2026-11-16)** ChangeLog: ML-DSA keygen, export-public, one-shot and
  multipart sign/verify available at the driver-dispatch layer, pure ML-DSA-87 only,
  "not yet exposed to applications"; **Xtensa assembly for the constant-time primitives**.
  Upstream `drivers/pqcp/src/psa_crypto_mldsa.c` has `tf_psa_crypto_mldsa_{expand_private_key,
  generate_key_custom,sign_message,verify_message,sign_setup,...}`;
  `drivers/pqcp/include/tf-psa-crypto/private/mldsa.h` defines the PSA ML-DSA IDs.
  No ML-KEM in its ChangeLog.
- **PSA Certified Crypto API 1.5 (final, June 2026)** integrates the 1.4 PQC Extension
  (LMS, HSS, XMSS, XMSS^MT, ML-DSA, SLH-DSA, ML-KEM).
- **RFC 10024 (Aug 2026)**: X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024.
- `mlkem-native` config offers `MLK_CONFIG_CUSTOM_ALLOC_FREE`, `SERIAL_FIPS202_ONLY`, native
  backend hooks; **no** REDUCE_RAM-style option (main-branch config header).
- ESP-IDF v6.1.1 defaults: main task stack 3584 B; TWDT 5 s with idle-task check on both CPUs;
  `MBEDTLS_INTERNAL_MEM_ALLOC` default; `SSL_IN_CONTENT_LEN` 16384, `SSL_OUT_CONTENT_LEN` 4096.

## 2. Feature set vs wolfSSL (public product pages used only as a checklist)

| Feature | Plan |
|---|---|
| ML-KEM-768/1024 (512 optional) – FIPS 203 | **P1** |
| TLS 1.3 hybrid groups – RFC 10024 | **P1** (X25519MLKEM768 first) |
| ML-DSA-44/65 sign+verify, 87 verify – FIPS 204; X.509 RFC 9881; TLS 1.3 auth | **P2** |
| LMS/HSS verify | P2 |
| XMSS/XMSS^MT verify; SLH-DSA-SHA2 verify (sign: go/no-go) | P3 |
| Pure ML-KEM TLS groups (`draft-ietf-tls-mlkem`) | Later: trivial once P4 exists; added if a peer requires it |
| LMS/XMSS **signing** with state | Excluded: needs atomic NVS state updates + flash-wear analysis; SP 800-208 expects HW-held keys |
| DTLS 1.3 + PQ | Excluded: not implemented in Mbed TLS 4.1 |
| Hybrid/composite certificates | Excluded until IETF LAMPS composite drafts stabilise |
| Falcon/FN-DSA, FrodoKEM, HQC | Excluded (FIPS 206 not final / not NIST-selected for TLS) |

## 3. Provenance policy (Phase 0, ≈ 1 wk, gates everything)

1. Allowed inputs pinned in `docs/proposed/pqc-provenance.md` (URL, version/commit, SHA-256):
   FIPS 202–205, SP 800-208, RFC 8554/8391/9881/10024, `draft-ietf-tls-mldsa` (pinned rev),
   PSA Crypto API 1.5, ACVP vectors, `mlkem-native`/`mldsa-native` (pinned commit + LICENSE),
   upstream TF-PSA-Crypto (pinned tag), ESP32-S3 TRM/datasheet.
2. Forbidden: wolfSSL source/history/patches/derived forks. People with wolfSSL PQC source
   exposure may **review and flag** issues but do not author or suggest code.
3. Enforcer: named maintainer reviewer checks a PR-template attestation line.
   Attestation custodian: owner's legal/compliance contact (named in the file).
4. DCO sign-off (`dco.txt`) + `Spec-Ref:` trailer per commit.
5. Legal sign-off recorded before Phase 0.5. (This plan is not legal advice.)

## 4. Phases

```
P0 ─► P0.5 ─► P1 ─┬─► P2 ─► P5a ─► P5b
                  ├─► P3 ─► P4
                  └─► P7
P0.5 ─► P6-early (kernel CT tests) ─► gates P3
P4,P5b ─► P6         P8 (ESP-IDF) alongside from P2
```

| Phase | Effort |
|---|---|
| P0 provenance | 1 wk |
| P0.5 upstream alignment | 3 wk |
| P1 PSA surface | 3 wk |
| P2 ML-DSA completion | 3 wk |
| P6-early CT kernels | 1.5 wk |
| P3 ML-KEM | 4 wk |
| P4 TLS hybrid incl. multi-share | 8 wk |
| P5a pk | 3 wk |
| P5b X.509/TLS auth | 4 wk |
| P6 performance | 3 wk |
| P7 hash-based | 5 wk |
| P8 ESP-IDF integration | 3 wk |
| **Total** | **≈ 41.5 wk** (±15 %) |

### Phase 0.5 – Upstream alignment
- Backport upstream TF-PSA-Crypto 1.3.0 `drivers/pqcp/` (ML-DSA driver, `private/mldsa.h`),
  the matching core dispatch changes and the Xtensa constant-time assembly onto
  `kct-idf-v6.1.1`, as cherry-picks with upstream commit IDs in the message
  (preferred over a full 1.3 bump, which would be a separate ESP-IDF release decision).
- Re-apply ESP driver hooks; record every touched core file in `docs/proposed/pqc-upstream-delta.md`.
- Standing check each phase start: upstream `development` ChangeLog, issues and PRs for ML-KEM
  and ML-DSA exposure; if upstream lands ML-KEM first, P3 switches to backport.
- **Exit:** `tests/scripts/all.sh` components `test_default_out_of_box`,
  `test_default_cmake_gcc_asan`, `test_full_cmake_clang`, `test_full_cmake_gcc_asan`,
  `test_psa_crypto_config_accel_*` green with the ML-DSA option on and off, plus an ESP-IDF
  v6.1.1 esp32s3 build of this tree.

### Phase 1 – PSA API surface
- Identifiers per PSA Crypto API 1.5: ML-DSA (taken from upstream `private/mldsa.h`),
  ML-KEM (`PSA_KEY_TYPE_ML_KEM_KEY_PAIR` 0x7004, public 0x4004, `PSA_ALG_ML_KEM` 0x0c000200),
  LMS/HSS/XMSS/XMSS^MT/SLH-DSA (needed by P7). Copied from the spec text, not from memory.
- `psa_encapsulate()` / `psa_decapsulate()` + dispatch; `PSA_WANT_*` + config checks.
- `PSA_EXPORT_PUBLIC_KEY_MAX_SIZE` must not grow for TLS when only ML-KEM is on (P4 uses its
  own buffer).
- **Exit:** (a) Phase 0.5 CI set green; (b) PQ off ⇒ `size` on `libtfpsacrypto.a`,
  `libmbedx509.a`, `libmbedtls.a` for the default config and
  `configs/config-suite-b.h` + `configs/crypto-config-suite-b.h` shows **0 B** .text/.data delta; (c) `PSA_ERROR_NOT_SUPPORTED` tests.

### Phase 2 – ML-DSA completion (on top of upstream driver)
- Instantiate 44/65 alongside 87; expose to applications behind `PSA_WANT_ALG_ML_DSA` etc.
- Hedged signing (`rnd` from `psa_generate_random`), deterministic variant, HashML-DSA.
- Import formats: seed (PSA default); document whether expanded-key import is supported.
- Persistent keys through ITS; check ESP-IDF NVS-backed ITS entry size for seed + metadata.
- FIPS-202: BYO mapping to `mbedtls_sha3_*` with `MLD_CONFIG_SERIAL_FIPS202_ONLY`.
- ESP defaults: `REDUCE_RAM` + `CUSTOM_ALLOC_FREE` → internal-RAM allocator (§5).
- Host stack analysis with `-fstack-usage` per entry point before silicon.
- **Exit:** ACVP ML-DSA keyGen/sigGen/sigVer (44/65/87) pass; vendored KAT matches;
  on S3: calling-task stack high-water ≤ 8 KB, heap within §5.

### Phase 6-early – constant-time kernels on silicon
- dudect on S3 for **kernels**: LX7 `MULL`/`MULUH`/`MULSH`, Montgomery/Barrett reduction,
  cmov/compare (upstream Xtensa assembly), compress/decompress, any libgcc helper the compiler
  emits. 10^7 measurements per kernel; pass = |t| < 4.5.
- Disassembly review of the built PQ objects for `__muldi3`/`__udivdi3`, divisions, and
  secret-dependent branches.
- **Exit:** report committed; any failure gets a constant-time replacement before P3.

### Phase 3 – ML-KEM
- Vendor `mlkem-native` (pinned tag) into `drivers/pqcp/mlkem-native/`; share config with
  mldsa (zeroize, namespace, BYO FIPS-202, `MLK_CONFIG_CUSTOM_ALLOC_FREE`); no REDUCE_RAM exists,
  so measure.
- Driver: keygen (seed `d||z`), import (seed form; if expanded `dk` import is offered, run
  FIPS 203 §7.3 hash check; `ek` import runs §7.2 modulus check), export, encaps, decaps.
- **Exit:** ACVP ML-KEM keyGen/encapDecap/validation pass; malformed ct ⇒ implicit-rejection key;
  invalid imports rejected; `-fstack-usage` report.

### Phase 4 – TLS 1.3 hybrid key exchange (RFC 10024)
Groups 0x11EB / 0x11EC / 0x11ED (confirm in IANA registry while coding). Share order per RFC
(ML-KEM first only for X25519MLKEM768). Work against the real code:
- `ssl_tls13_client.c:183-305`: recognise hybrid groups; **multi-key-share** ClientHello
  (default: X25519MLKEM768 + X25519) → array of private-key slots in the handshake struct,
  destroyed when the server picks one.
- `ssl_tls13_generic.c:1501-1615`: hybrid peer-share parse into a dedicated buffer (sized for
  1216 B client / 1120 B server for X25519MLKEM768, 1665 B server for P-384 variant).
- Server (`ssl_tls13_server.c`): select group, `psa_encapsulate` while writing ServerHello,
  keep the ML-KEM secret key object in the handshake struct until the key schedule; derive-capable
  policy.
- `ssl_tls13_keys.c:1423-1501`: compute ECDH secret, concatenate with ML-KEM secret in RFC order
  into the existing heap `shared_secret`, then the unchanged schedule.
- HRR and every abort path destroy all slots (tests per path).
- ClientHello ≈ 1.3 KB fits `SSL_OUT_CONTENT_LEN` 4096.
- **Exit:** ssl-opt tests `tls13_hybrid_<group>_{cli,srv}`, `_hrr`, `_classical_server_1rtt`
  (assert no HRR against classical-only server), `_bad_ct`, `_bad_share_len` vs OpenSSL ≥ 3.5
  (added to CI docker image); on S3 with Wi-Fi up: hybrid handshake time p99 ≤ classical + 150 ms
  and per-connection heap delta ≤ §5.

### Phase 5a – pk layer
- PSA-backed ML-DSA pk type (`extras/pk.c`, `pk_wrap.c`, `pk_internal.h`), SPKI/PKCS#8 parse/write
  (`pkparse.c`, `pkwrite.c`), verify/sign via `psa_{sign,verify}_message` (no pre-hash).
- **Exit:** pk suite round-trips DER/PEM; sign/verify via pk.

### Phase 5b – X.509 and TLS 1.3 auth
- RFC 9881 OIDs (…3.4.3.17/.18/.19) in `x509_oid.c`; message-based verify branches in
  `x509_crt.c` (chain, CRL, CSR); writers.
- Signature schemes 0x0904–0x0906 (`draft-ietf-tls-mldsa`, pinned rev), TLS 1.3 only.
- ML-DSA-65 chain ≈ 11 KB+ fits `SSL_IN_CONTENT_LEN` 16384; document the minimum.
- **Exit:** ssl-opt `tls13_mldsa{44,65}_{srv,mutual}`; x509 tests with OpenSSL-generated certs.

### Phase 6 – performance and whole-operation timing
- ESP-IDF bench app: cycles (p50/p99/max over 1000 runs), internal heap peak, stack high-water,
  .text per option.
- Keccak choice (mbedtls vs bundled). Xtensa native backend only if ML-KEM-768 keygen+encaps
  p99 > §5 target; PIE semantics must be read from the TRM first.
- Whole-operation CT: ML-KEM decaps valid vs invalid ct, 24 h cap per test; ML-DSA sign with fixed
  message and `rnd`, comparing per-rejection-iteration timing (whole-op time legitimately varies).
- **Exit:** §5 filled with measured numbers; each meets threshold or has an owner waiver.

### Phase 7 – Hash-based signatures
- PSA wiring of LMS/HSS verify; XMSS/XMSS^MT verify (RFC 8391); SLH-DSA-SHA2 verify (FIPS 205;
  first reassess integrating a maintained permissively licensed implementation).
- SLH-DSA sign go/no-go: SHA2-128s sign p99 on S3 must stay under the TWDT (5 s, idle-task
  check on both CPUs — so also measure with the signing task pinned and priorities as shipped),
  or callers must accept documented WDT handling. Benchmark ESP SHA accelerator vs software
  SHA-256 on SLH-DSA call patterns; use HW only if faster.
- **Exit:** ACVP SLH-DSA sigVer; RFC 8554/8391 vectors.

### Phase 8 – ESP-IDF v6.1.1 integration (ESP-IDF repo, owner named)
- Kconfig per algorithm (default off), PQ options `depends on MBEDTLS_INTERNAL_MEM_ALLOC`;
  CMake lists for `drivers/pqcp`; PQCP allocator → `heap_caps_malloc(MALLOC_CAP_INTERNAL|
  MALLOC_CAP_8BIT)`; debug-build assert `!esp_ptr_external_ram()` on PQ secret buffers;
  unit-test app; `https_request` example with X25519MLKEM768.
- `sbom.yml` entries and third-party licence notices for `mlkem-native`/`mldsa-native`.
- **Exit:** ESP-IDF CI builds esp32s3 with each option on/off; unit-test app passes on DevKit.

## 5. Budgets (thresholds are proposals for owner approval)

PSRAM policy: secrets, seeds, expanded keys, PQ working buffers and TLS handshake secrets live in
internal RAM only (Kconfig dependency + allocator + debug assert above).

| Operation (S3, 240 MHz) | Known today (mldsa-native REDUCE_RAM table) | Threshold |
|---|---|---|
| ML-DSA-44 keygen(PCT) / sign / verify | 36 192 / 32 448 + 2 560 sk expansion / 22 464 B | heap ≤ 40 KB |
| ML-DSA-65 keygen(PCT) / sign / verify | 50 048 / 44 768 + 4 032 ≈ 48 800 / 30 720 B | heap ≤ 52 KB (tight) |
| ML-DSA-87 verify | 41 216 B | verify-only on S3 by default |
| ML-KEM-768 keygen / encaps / decaps | measure (P3) | heap ≤ 16 KB; p99 ≤ 100 ms each |
| Per-TLS-connection delta, hybrid + multi-share | measure (P4) | ≤ 8 KB over classical |
| .text per option | measure (P6) | ML-KEM ≤ 30 KB, ML-DSA ≤ 40 KB |
| Calling-task stack | `-fstack-usage` (P2/P3) | ≤ 8 KB |
| Free internal heap with Wi-Fi + 1 TLS session | measure baseline | ≥ 30 KB left |

Seed-form keys: each sign re-expands (cost ≈ part of keygen time); included above for RAM.

## 6. Risks
| Risk | Mitigation |
|---|---|
| Licence contamination | §3, enforcer, legal sign-off |
| Upstream diverges / lands ML-KEM | P0.5 backport, standing check, delta log |
| Upstream-experimental options change | pinned commits, full rerun on bump |
| LX7 kernel not constant-time | P6-early gate before P3 |
| RAM (ML-DSA-65 sign margin ~3 KB) | measure P2; fall back to ML-DSA-44 default |
| SLH-DSA sign vs TWDT | verify-only default, measured go/no-go |
| `draft-ietf-tls-mldsa` codepoints change | pinned rev; interop tests decide |
| Prototype users depend on `feature/pqc_support` behaviour | D2, migration note |
| ESP-IDF integration lag | P8 owner in ESP-IDF repo |

## 7. Test & CI
ACVP JSON→`.data` converter; suites under `tf-psa-crypto/tests/suites/`; `all.sh` components
`pqcp_full`, `pqcp_reduce_ram`, `pqcp_tls_hybrid`; ASan/UBSan/Valgrind; ssl-opt IDs above;
OpenSSL 3.5 in CI image; ESP32-S3 DevKit runner (QEMU for S3 unverified).

## 8. Open items
PSA 1.5 encodings for ML-KEM/LMS/XMSS/SLH-DSA from spec text (P1); IANA confirmation of
0x11EB–0x11ED (P4); `draft-ietf-tls-mldsa` revision (P5b); PIE semantics (P6); upstream TF-PSA-Crypto
commit list to cherry-pick for 1.3.0 ML-DSA + Xtensa CT (P0.5).
