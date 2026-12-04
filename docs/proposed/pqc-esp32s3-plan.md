# Plan: Independent post-quantum implementation for ESP32-S3 (wolfSSL-PQC feature parity)

Status: FINAL DRAFT v4.2 (critic loop: 6.0 → 6.8 → 6.8 → 7.4; stopped at the 4-iteration cap) · Date: 2026-12-04 · Target base: fork branch **`kct-idf-v6.1.1`** (`ce3f348`,
Mbed TLS 4.1.1 / TF-PSA-Crypto 1.1.1) for ESP-IDF **v6.1.1**

Changes v3→v4: Phase 2 rebuilt on upstream 1.3.0's own SHAKE path, allocator and key format;
KEM shared-secret handling specified with PSA key attributes; shared size macros (`pk`
`pub_raw`, handshake `peerkey`, `debug.c`) decoupled; constant-time tests aimed at the PQCP
`ct.h` primitives and gating P2; ACVP derandomised test hooks; fuzzing; similarity scan and
AI-assisted-code clause; all hybrid share sizes; SLH-DSA settled verify-only; QEMU resolved.
v4→v4.1: outgoing-record limit for ML-DSA certificates; ML-KEM decision D5 and known RAM figures;
size-macro audit list; wider provenance scan; entropy; dudect method; allocator shim moved to P2;
SBOM location corrected; debug.c fix corrected.
v4.1→v4.2: §8 open items resolved against primary sources (PSA 1.5 encodings, IANA registries,
upstream commit history); Phase 0.5 rewritten as a tree import because of the driver-wrapper
generation conflict; PIE and similarity threshold remain open with reasons.

## 0. Scope, provenance model, decisions

**Goal:** give the ESP-IDF v6.1.1 Mbed TLS fork the post-quantum *capabilities* wolfSSL ships,
with zero wolfSSL-derived content.

**Why:** wolfSSL is GPLv3 from 5.8.2 (July 2025); 5.8.4+ adds a GPLv2 exception for a named
project list that does not include ESP-IDF; commercial licence otherwise. This repo is
`Apache-2.0 OR GPL-2.0-or-later`; wolfSSL-derived code would impose GPLv3 on every product
linking it.

**Owner decisions** (answered 2026-12-04: D1 = A, D2 = supersede, D3 = heap with public-only
PSRAM, D4/D5 = as recommended)

| ID | Question | Decision | Needed before |
|---|---|---|---|
| D1 | Integrate permissively licensed PQCP code + upstream TF-PSA-Crypto driver (A) or write every primitive from FIPS text (B)? | **A**: `mlkem-native`/`mldsa-native` (Apache-2.0 OR ISC OR MIT, C90, CBMC memory-safety proofs), upstream driver (same licence as this repo). B adds ≥ 30 engineer-weeks + external side-channel review | P0.5 |
| D2 | Extend or supersede the `feature/pqc_support` prototype (§1.1)? | **Supersede**; harvest tests | P4 |
| D3 | PQCP working memory: upstream static `.bss` pool (`TF_PSA_CRYPTO_PQCP_BUFFER_ALLOC`) or heap? Use PSRAM? | **Heap** via `MLD/MLK_CONFIG_CUSTOM_ALLOC_FREE`, not the static pool (it would permanently reserve ≈ 50 KB DRAM). The owner's products have PSRAM but **no flash encryption**, so PSRAM holds only public data: ML-DSA verify working memory goes to PSRAM when present; keygen/sign/encaps/decaps working memory and all keys stay in internal RAM (§5) | P2 |
| D4 | ML-DSA private-key storage: seed only, or seed‖expanded? | Use upstream's existing expansion (`tf_psa_crypto_mldsa_expand_private_key`, standard vs custom key buffers): volatile keys seed‖expanded; persistent keys stored seed-only (32 B ITS blob) | P2 |
| D5 | ML-KEM key representation and keygen PCT for ephemeral TLS keys | Ephemeral TLS keys: keep expanded `dk` in the slot for the handshake's lifetime (avoids re-expansion on decaps, costs 2400 B per 768 slot); persistent keys: 64 B seed. `MLK_CONFIG_KEYGEN_PCT` **on** (FIPS 203 practice; keygen heap 15 552 vs 10 176 B for 768) unless P6 shows the handshake budget is missed | P3 |

With D1 = A no wolfSSL input exists anywhere, so this is an **independent-implementation
policy**, not a two-team clean room. Effort figures (§4) are my estimates for one engineer who
knows Mbed TLS internals, not measurements; re-baseline after P2.

## 1. Verified starting point

### 1.0 This tree (`kct-idf-v6.1.1`)
| Item | State | Evidence |
|---|---|---|
| ML-DSA | `mldsa-native` vendored, 15-line stub driver, only level 87 instantiated; experimental `TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED`, `..._87_ENABLED` | `tf-psa-crypto/drivers/pqcp/src/*`, `include/psa/crypto_config.h:2013-2045` |
| mldsa-native config | In-tree `pqcp-config.h` **sets** `CUSTOM_ZEROIZE`, `INTERNAL_API_QUALIFIER`, `MULTILEVEL_BUILD`, `NAMESPACE_PREFIX`, `NO_RANDOMIZED_API`, `NO_SUPERCOP`. **Available, not set:** `REDUCE_RAM`, `CUSTOM_ALLOC_FREE` (both [EXPERIMENTAL]), `SERIAL_FIPS202_ONLY`; constant-time via own `mld_value_barrier_*`/cmov in `ct.h` (does not use `mbedtls_ct_*`) | `pqcp-config.h:61`, `mldsa_native_config.h:445,635,681`, `mldsa/src/ct.h:99-124` |
| ML-KEM, PSA PQC IDs, `psa_encapsulate` | Absent | grep `tf-psa-crypto/include` |
| LMS | `extras/lms.c`, `lmots.c`; sign behind `MBEDTLS_LMS_PRIVATE` | `crypto_config.h:762-785` |
| pk | `extras/pk.c, pk_wrap.c, pkparse.c, pkwrite.c`; `pub_raw[MBEDTLS_PK_MAX_PUBKEY_RAW_LEN]` inline in every `mbedtls_pk_context` | `include/mbedtls/pk.h:124` |
| TLS 1.3 key exchange | one `xxdh_psa_privkey`, `xxdh_psa_peerkey[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE]` (`library/ssl_misc.h:757-762`); secret computed in key schedule into a heap buffer sized from ECDH bits via `psa_raw_key_agreement` (`ssl_tls13_keys.c:1423-1501`); client knows ECDHE/FFDH only (`ssl_tls13_client.c:183-305`), sends **one** key share (`:300`) | |
| Other size-macro users | `buf[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE]` on stack | `library/debug.c:213` |
| ESP hooks | `core/psa_crypto_driver_wrappers.h:51-110`; drivers in ESP-IDF `components/mbedtls/port/psa_driver/` | |

### 1.1 Prototype `origin/feature/pqc_support` (`3deef6a`, Espressif author, 2026-06-19)
Client-side X25519MLKEM768 + ML-DSA-65 auth, 24 files / +792 lines, via **liboqs** (MIT),
outside PSA (raw `mlkem_sk` in handshake struct), cites draft-ecdhe-mlkem-04,
`MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_GROUP_X25519MLKEM768` **default-on** and requires liboqs.
Superseded (D2): adds a dependency not in ESP-IDF, keeps secrets outside PSA, client-only,
default-on. Harvest test certificates, interop setup, author notes; author attests in P0.

### 1.2 Upstream and ecosystem (checked 2026-12-03)
- **TF-PSA-Crypto 1.3.0 (2026-11-16)**: ML-DSA keygen/export-public/one-shot + multipart
  sign/verify at the driver-dispatch layer, pure ML-DSA-87 only, "not yet exposed to applications";
  Xtensa assembly for `mbedtls_ct_*` (`utilities/constant_time_impl.h`, `MBEDTLS_CT_XTENSA_ASM`).
  Driver details that this plan builds on (all in `drivers/pqcp/` on `development`):
  - SHAKE routed through `psa_driver_wrapper_xof_*` (`src/fips202_psa.h`); opt-out
    `TF_PSA_CRYPTO_PQCP_OWN_SHAKE`.
  - `TF_PSA_CRYPTO_PQCP_BUFFER_ALLOC` + `_ALLOC_BUFFER_SIZE`: static bump allocator, locked with
    `mbedtls_mutex_*` when `MBEDTLS_THREADING_C` (`src/pqcp_buffer_alloc.{c,h}`).
  - Key buffer = 32-B seed or seed‖expanded-sk; `sign_message` dispatches on length.
  - Signing currently passes `rnd = {0}` (deterministic only).
  - Stack arrays `secret[EXPANDED_SECRET_MAX]` + `public[PUBLIC_KEY_MAX]` in sign-from-seed
    (≈ 7.5 KB for level 87).
  - No ML-KEM anywhere in its ChangeLog.
- **PSA Certified Crypto API 1.5 (final, June 2026)** integrates the 1.4 PQC Extension.
- **RFC 10024 (Aug 2026)** hybrid groups.
- `mlkem-native`: `MLK_CONFIG_CUSTOM_ALLOC_FREE`, `SERIAL_FIPS202_ONLY`, `FIPS202_CUSTOM_HEADER`,
  native-backend hooks, `CT_TESTING_ENABLED`; **no** REDUCE_RAM option.
- ESP-IDF v6.1.1 defaults: main task stack 3584 B; TWDT 5 s, idle check on both CPUs;
  `MBEDTLS_INTERNAL_MEM_ALLOC`; `MBEDTLS_THREADING_C` on (pthread); `SSL_IN_CONTENT_LEN` 16384,
  `SSL_OUT_CONTENT_LEN` 4096.
- Espressif QEMU fork has an ESP32-S3 machine (`espressif/qemu` `esp-develop`,
  `hw/xtensa/esp32s3.c`): used for functional CI only, never timing/CT.

## 2. Feature set vs wolfSSL (public product pages as a checklist only)

| Feature | Plan |
|---|---|
| ML-KEM-768/1024 (512 optional) – FIPS 203 | **P1 priority** |
| TLS 1.3 hybrid groups – RFC 10024 | **P1** (X25519MLKEM768 first) |
| ML-DSA-44/65 sign+verify, 87 verify – FIPS 204; X.509 RFC 9881; TLS 1.3 auth | **P2** |
| LMS/HSS verify | P2 |
| XMSS/XMSS^MT verify; SLH-DSA-SHA2 verify | P3 |
| SLH-DSA signing | Excluded on S3: "s" variants are far too slow for interactive use under a 5 s TWDT (pqm4-class cycle counts); revisit only on request |
| Pure ML-KEM TLS groups (`draft-ietf-tls-mlkem`) | Later; small once P4 exists |
| LMS/XMSS signing with state | Excluded: needs atomic NVS state + flash-wear analysis; SP 800-208 expects HW-held keys |
| DTLS 1.3 + PQ | Excluded: not in Mbed TLS 4.1 |
| Hybrid/composite certificates | Excluded until IETF LAMPS drafts stabilise |
| Falcon/FN-DSA, FrodoKEM, HQC | Excluded |

## 3. Provenance policy (Phase 0, ≈ 1 wk, gates everything)

1. **Allowed inputs** pinned in `docs/proposed/pqc-provenance.md` (URL, version/commit, SHA-256):
   FIPS 202–205, SP 800-208, RFC 8554/8391/9881/10024, `draft-ietf-tls-mldsa` (pinned rev),
   PSA Crypto API 1.5, ACVP vectors, `mlkem-native`/`mldsa-native` (pinned commit + LICENSE),
   upstream TF-PSA-Crypto (pinned commits), ESP32-S3 TRM/datasheet.
2. **Forbidden:** wolfSSL source/history/patches/derived forks. People with wolfSSL PQC source
   exposure may review and **flag** problems but not author or propose code.
3. **AI-assisted code:** allowed only if the PR declares the tool and the author reviewed every
   line against the allowed inputs; it goes through the same scan (item 4). (This plan itself was
   drafted with an AI assistant.)
4. **Mechanical check:** CI job run by a non-author compares every PR's added C against wolfSSL
   sources — all of `src/` (incl. `tls.c` TLSX_KeyShare*, `internal.c`) and `wolfcrypt/src/`
   (incl. `asn.c`, `wc_mlkem*.c`, `dilithium.c`, `wc_lms*.c`, `wc_xmss*.c`, SLH-DSA files,
   `port/**`, `*.S`) — for all added C **and assembly**, with ScanCode-toolkit copyright/licence detection plus a token-run matcher
   (`scripts/pqc_similarity_scan.py`, not JPlag: JPlag scores whole-file similarity between
   pairs of submissions, while the rule here is about any shared run of tokens in added lines);
   a run of ≥ 32 consecutive raw tokens (constant tables and `#include` lists excluded) blocks merge
   pending review; runs of 20–31 tokens are listed for the reviewer without blocking. Threshold
   calibrated 2026-12-04 (below). The scan catches copying, not paraphrase: renamed identifiers
   defeat raw-token matching, and the normalised mode is too noisy to block on (≥ 48 tokens still
   matched 10 times in mbedtls' own crypto). The attestation (item 5) covers the rest. Job:
   `.github/workflows/pqc-provenance-scan.yml`. Output gives locations only, never wolfSSL text,
   so authors can read it without exposure.
   wolfSSL sources live only in that job's container, never in the repo or on authors' machines.
5. Enforcer: named maintainer checks the PR-template attestation. Custodian of attestations:
   owner's legal/compliance contact. DCO sign-off + `Spec-Ref:` trailer per commit.
   **Named 2026-12-04:** maintainer and custodian are both The Kinky Coder (the owner). The
   owner is also an author, so for their own PRs the attestation is self-checked; the scan job
   remains the independent check.
6. Legal sign-off recorded before P0.5 (this plan is not legal advice). **Signed off by The Kinky
   Coder, 2026-12-04.**

## 4. Phases

```
P0 ─► P0.5 ─► P6-early ─► P1 ─┬─► P2 ─► P5a ─► P5b
                              ├─► P3 ─► P4
                              └─► P7
P4, P5b ─► P6           P8 (ESP-IDF) and P9 (fuzzing) run alongside from P2
```

| Phase | Effort |
|---|---|
| P0 provenance + scan job | 1.5 wk |
| P0.5 upstream alignment | 3 wk |
| P6-early CT kernels | 1.5 wk |
| P1 PSA surface | 3 wk |
| P2 ML-DSA completion (+ ACVP hooks) | 4 wk |
| P3 ML-KEM (+ ACVP hooks) | 5 wk |
| P4 TLS hybrid incl. multi-share | 8 wk |
| P5a pk (+ size decoupling) | 3.5 wk |
| P5b X.509/TLS auth | 4 wk |
| P6 performance | 3 wk |
| P7 hash-based verify | 6 wk |
| P8 ESP-IDF integration | 3 wk |
| P9 fuzzing | 2 wk |
| Review latency / rebase contingency (15 %) | 7 wk |
| **Total** | **≈ 55 wk** |

### Phase 0.5 – Upstream alignment
- Upstream history makes per-commit cherry-picking impractical: ≈ 90 commits touch
  `drivers/pqcp/` between v1.1.1 and v1.3.0 (`gh api .../commits?path=drivers/pqcp`), inside a
  2381-commit range. Instead, **import the v1.3.0 file state** of the PQ-relevant set, as one
  commit per area citing tag `v1.3.0`:
  - `drivers/pqcp/` (driver +793/-1, `fips202_psa.h`, `pqcp_buffer_alloc.{c,h}`,
    `include/tf-psa-crypto/private/{mldsa.h,crypto_struct_pqcp.h}`, `pqcp-config.h`,
    `wrap_mldsa_native.c`); `mldsa-native` itself needs **no** update (same pinned commit
    `5772b4f` at v1.1.1 and v1.3.0);
  - `include/psa/crypto_config.h` PQCP options (+111/-6), `dispatch/psa_crypto_driver_wrappers_no_static.h`;
  - driver-wrapper templates + `scripts/data_files/driver_jsons/pqcp_driver.json`;
  - tests: `test_suite_psa_crypto_mldsa.*` (incl. `.dilithium_py.data`, `.multipart`, `.poison`),
    `test_suite_pqcp_mldsa.*`, `test_suite_dispatch_transparent.mldsa_multipart.data`,
    `tests/scripts/components-pqcp.sh`, `scripts/maintainer/generate_mldsa_tests.py`;
  - constant-time: `utilities/constant_time_impl.h`/`_internal.h`, `include/mbedtls/constant_time.h`
    (Xtensa path `d8c6d0f755` + follow-ups `0daa3ab4c2`, `49b8de4056`, `263ed9a821`, `40e3f4d82d`;
    Spectre-v1 `7380b26aa7` is separate and optional).
- **Driver-wrapper conflict (the hard part):** in this fork `core/psa_crypto_driver_wrappers.h`
  is a generated file whose ESP hooks were hand-edited into the *output*; the jinja template has
  no `ESP_` references. Upstream's ML-DSA dispatch is +497 lines in the *template*. Regenerating
  would drop every ESP hook. Resolution: move the ESP hooks into the template (or ESP driver JSON
  descriptions) first, verify the regenerated header is byte-identical to today's, then import
  the upstream template changes. Budget stays 3 wk but this step is on the critical path.
  **Done 2026-12-04:** every ESP hook is now in the two `.jinja` templates. 59 hunks were placed
  by exact line mapping (fuzzy `git apply` put `verify_hash` code into `sign_hash_start`, so it
  was abandoned). The include and ID blocks are literal text after the JSON loops, and
  `esp_sha`/`esp_aes` were dropped from `driverlist.json` because each listed driver adds an
  empty iteration (a blank line) to every JSON-driven dispatch loop. Regenerated output matched
  the committed files in every non-blank line; reproducing the last 7 blank lines would have
  meant editing the shared `OS-template-*.jinja`, so the regenerated files were committed
  instead. `generate_driver_wrappers.py` now reproduces `core/` byte for byte.
- A full 1.3 bump is an ESP-IDF release decision, not ours.
- Log touched core files in `docs/proposed/pqc-upstream-delta.md`.
- Standing check at each phase start: upstream `development` ChangeLog, issues, PRs for ML-KEM /
  ML-DSA exposure; if upstream lands ML-KEM first, P3 becomes a backport.
- **Exit:** `tests/scripts/all.sh` components `test_default_out_of_box`,
  `test_default_cmake_gcc_asan`, `test_full_cmake_clang`, `test_full_cmake_gcc_asan`,
  `test_psa_crypto_config_accel_*` green with ML-DSA on and off; ESP-IDF v6.1.1 esp32s3 build.
  The tip of P0.5 is the **size baseline** for all later "0 B delta" checks.

### Phase 6-early – constant-time kernels on silicon (gates P2 exit and P3 start)
- Method: timing via `CCOUNT`; test code and data in IRAM/DRAM (no flash-cache effects);
  measuring task pinned to core 1 at max priority with interrupts masked around each sample,
  core 0 idle; input classes fixed-vs-random generated from a seeded DRBG and interleaved randomly.
- dudect on an S3 DevKit for the primitives as GCC emits them for LX7 at the ESP-IDF optimisation
  level: `mld_value_barrier_*`/cmov and Montgomery/Barrett reduction from mldsa-native `ct.h`;
  the same from the pinned mlkem-native commit (built out-of-tree until P3 vendors it), including
  compress/decompress; LX7 `MULL`/`MULUH`/`MULSH`; any libgcc helper emitted. 10^7 measurements
  per kernel, pass = |t| < 4.5.
- Disassembly review of built PQ objects for `__muldi3`/`__udivdi3`, divisions, secret-dependent
  branches.
- **Exit:** report committed; failures get a constant-time replacement (custom backend hook)
  before P2 exits / P3 starts.

### Phase 1 – PSA API surface
- Size macros: upstream `crypto_sizes.h` has no PQ terms yet. Decide per macro whether ML-DSA/
  ML-KEM enter `PSA_EXPORT_KEY_PAIR_MAX_SIZE`, `PSA_EXPORT_PUBLIC_KEY_MAX_SIZE`,
  `PSA_SIGNATURE_MAX_SIZE` (→ `MBEDTLS_PK_SIGNATURE_MAX_SIZE`, `pk.h:64`), KEM ciphertext/
  shared-secret sizes, and the derived `MBEDTLS_PSA_STATIC_KEY_SLOT_BUFFER_SIZE`. Deliverable:
  `git grep` audit of every user, committed as a table in the delta log; known users to fix:
  `xxdh_psa_peerkey` (`ssl_misc.h:761`), `debug.c:213`, `sig[]` stack array in
  `x509write_crt.c:390` (4627 B with ML-DSA-87), `pub_raw[]` (`pk.h:124`), static key slots.
- Identifiers, verified against PSA Crypto API 1.5 Appendix B (encodings), 2026-12-04:

  | Identifier | Value |
  |---|---|
  | `PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY` / `_KEY_PAIR` | 0x4002 / 0x7002 |
  | `PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY` / `_KEY_PAIR` | 0x4004 / 0x7004 |
  | `PSA_KEY_TYPE_LMS_PUBLIC_KEY` / `HSS` / `XMSS` / `XMSS_MT` (public only) | 0x4007 / 0x4008 / 0x400B / 0x400D |
  | SLH-DSA families SHA2-s / SHA2-f / SHAKE-s / SHAKE-f (public / pair) | 0x4182/0x7182, 0x4184/0x7184, 0x418B/0x718B, 0x418D/0x718D |
  | `PSA_ALG_ML_DSA` / `DETERMINISTIC_ML_DSA` | 0x06004400 / 0x06004500 |
  | `PSA_ALG_HASH_ML_DSA(h)` / `DETERMINISTIC_HASH_ML_DSA(h)` | 0x060046hh / 0x060047hh |
  | `PSA_ALG_SLH_DSA` / `DETERMINISTIC_SLH_DSA` | 0x06004000 / 0x06004100 |
  | `PSA_ALG_HASH_SLH_DSA(h)` / deterministic | 0x060042hh / 0x060043hh |
  | `PSA_ALG_LMS` / `HSS` / `XMSS` / `XMSS_MT` | 0x06004800 / 0x06004900 / 0x06004A00 / 0x06004B00 |
  | `PSA_ALG_ML_KEM` | 0x0C000200 |
  | `PSA_ALG_SHAKE128` / `SHAKE256` (XOF) | 0x0D000100 / 0x0D000200 |

  ML-DSA values match upstream `private/mldsa.h` (upstream fixed its ML-DSA public-key value in
  `6bd806d09e`; import that version). Copy into headers from the spec page, not from this table.
- `psa_encapsulate()`/`psa_decapsulate()` + dispatch, compiled only when a KEM is wanted
  (`PSA_WANT_ALG_ML_KEM`); `PSA_WANT_*` + config checks.
- **Exit:** (a) P0.5 CI set green; (b) PQ off ⇒ `size` of `libtfpsacrypto.a`, `libmbedx509.a`,
  `libmbedtls.a` for the default config and `configs/config-suite-b.h` +
  `configs/crypto-config-suite-b.h` equal to the P0.5 baseline (0 B); (c) with ML-KEM wanted but no
  driver, `PSA_ERROR_NOT_SUPPORTED` tests.

### Phase 2 – ML-DSA completion (on the upstream driver)
- Instantiate 44/65 alongside 87; expose behind `PSA_WANT_ALG_ML_DSA`/`..._DETERMINISTIC_ML_DSA`.
- Hedged signing: replace upstream's `rnd = {0}` with `psa_generate_random` output when
  `PSA_ALG_ML_DSA`; keep zero `rnd` for the deterministic algorithm. HashML-DSA.
- SHAKE: keep upstream `psa_driver_wrapper_xof_*` path (no ESP SHA-3 hardware, so it reaches
  builtin `sha3.c`); no separate BYO mapping.
- Memory (D3): `MLD_CONFIG_REDUCE_RAM` + `CUSTOM_ALLOC_FREE` → a small heap shim written **in
  this phase** (without it mldsa-native puts ≈ 44 KB of ML-DSA-65 sign buffers on the stack); P8
  only packages it. The shim takes an operation class set by the driver entry point: **public**
  (verify, export-public) allocates `MALLOC_CAP_SPIRAM` when PSRAM is present, else internal;
  **secret** (keygen, sign, encaps, decaps, key expansion) always allocates
  `MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT`. Verify-from-PSRAM cuts internal-RAM use by 22–41 KB. upstream static pool remains selectable; its lock uses `mbedtls_mutex_*`, so require
  `MBEDTLS_THREADING_C` (ESP-IDF default on) when the pool is chosen on dual-core S3.
- Keys (D4): seed-only persistent storage, expand on load; check ESP-IDF ITS blob limits.
- Stack: move upstream's `secret`/`public` stack arrays (sign-from-seed and the 2592 B
  `public[]` arrays in expand/keygen) into the allocator (upstream contribution); `-fstack-usage` per entry point on host.
- ACVP: `MBEDTLS_TEST_HOOKS`-only entry points that take `rnd` explicitly, used by the ACVP
  `.data` suites (hedged sigGen vectors provide `rnd`).
- **Exit:** ACVP ML-DSA keyGen/sigGen/sigVer (44/65/87) pass; vendored KAT matches; P6-early
  passed; on S3 each op's absolute calling-task stack high-water ≤ 8 KB and heap within §5.

### Phase 3 – ML-KEM
- Vendor `mlkem-native` (pinned tag) into `drivers/pqcp/mlkem-native/`; reuse upstream patterns:
  SHAKE via `fips202_psa.h` (`MLK_CONFIG_FIPS202_CUSTOM_HEADER`), zeroize, namespace,
  `MLK_CONFIG_CUSTOM_ALLOC_FREE`.
- Driver: keygen (seed `d||z`), import of seed form (and `ek` for public keys with FIPS 203 §7.2
  modulus check; if expanded `dk` import is offered, §7.3 hash check), export, encaps, decaps.
- KEM output: shared secret returned as a key object per PSA 1.5.
- ACVP: test-hook entry points taking encapsulation randomness `m` and keygen seeds.
- **Exit:** ACVP ML-KEM keyGen/encapDecap/validation pass; malformed ct ⇒ implicit-rejection key;
  invalid imports rejected; `-fstack-usage` report.

### Phase 4 – TLS 1.3 hybrid key exchange (RFC 10024)
Groups 0x11EB / 0x11EC / 0x11ED — **confirmed** in the IANA TLS Supported Groups registry
(last updated 2026-11-05), all referencing RFC 10024; only X25519MLKEM768 is Recommended = Y. Shares (RFC order:
ML-KEM first only for X25519MLKEM768):

| Group | Client share | Server share |
|---|---|---|
| X25519MLKEM768 | 1216 B | 1120 B |
| SecP256r1MLKEM768 | 1249 B | 1153 B |
| SecP384r1MLKEM1024 | 1665 B | 1665 B |

Hybrid share buffer sized to the max over compiled-in groups, **separate** from
`xxdh_psa_peerkey` (§ size decoupling below).

- Client (`ssl_tls13_client.c:183-305`): recognise hybrid groups; multi-key-share ClientHello
  (default X25519MLKEM768 + X25519, ≈ 1.5 KB, fits `SSL_OUT_CONTENT_LEN` 4096) → array of
  key slots, destroyed when the server picks one.
- Peer-share parsing (`ssl_tls13_generic.c:1501-1615`) into the hybrid buffer.
- Server (`ssl_tls13_server.c`): import the client's `ek` as a volatile ML-KEM public key,
  `psa_encapsulate` while writing ServerHello; keep the resulting **shared-secret key** (not an
  ML-KEM secret key) in the handshake struct until the key schedule.
- Shared-secret key attributes: `PSA_KEY_TYPE_DERIVE`, usage `PSA_KEY_USAGE_EXPORT`, volatile,
  algorithm none. In `ssl_tls13_keys.c:1423-1501`: compute ECDH secret, export the KEM secret,
  concatenate in RFC order into a buffer sized ECDH-bytes + 32, feed the unchanged HKDF schedule,
  zeroize, destroy the key.
- Every abort path and HRR destroys all slots and the shared-secret key (test per path, checked
  with PSA key-slot leak detection in test builds).
- **Exit:** ssl-opt `tls13_hybrid_<group>_{cli,srv}`, `_hrr`, `_classical_server_1rtt` (asserts no
  HRR against a classical-only server), `_bad_ct`, `_bad_share_len` vs OpenSSL ≥ 3.5 (added to CI
  image); key-slot leak tests; on S3 with Wi-Fi up: hybrid handshake p99 ≤ classical + 150 ms and
  per-connection heap delta ≤ §5.

### Phase 5a – pk layer and size decoupling
- PSA-backed ML-DSA pk type (`extras/pk.c`, `pk_wrap.c`, `pk_internal.h`), SPKI/PKCS#8
  parse/write, sign/verify via `psa_{sign,verify}_message`.
- Store ML-DSA public keys **out of line** (heap pointer) so `MBEDTLS_PK_MAX_PUBKEY_RAW_LEN` and
  `pub_raw[]` in every `mbedtls_pk_context` don't grow.
- Decouple from the PQ-inclusive PSA maxima: `xxdh_psa_peerkey` (`ssl_misc.h:761`, ECDH/FFDH
  maximum); `debug.c:213` `debug_print_pk` (prints any certificate key incl. RSA: size with a
  classical pk maximum and print PQ keys truncated or from a heap buffer); `x509write_crt.c:390`
  `sig[]` (heap-allocate for PQ); static key-slot buffer size (document the PQ cost or keep PQ
  keys out of static slots).
- **Exit:** pk suite round-trips DER/PEM; `sizeof(mbedtls_pk_context)`, `sizeof(mbedtls_x509_crt)`,
  `sizeof(mbedtls_ssl_handshake_params)` and `MBEDTLS_PSA_STATIC_KEY_SLOT_BUFFER_SIZE` with PQ on
  equal their PQ-off values; `x509write_crt` stack high-water unchanged (unit test asserts).

### Phase 5b – X.509 and TLS 1.3 auth
- RFC 9881 OIDs (…3.4.3.17/.18/.19) in `x509_oid.c`; message-based verify branches in
  `x509_crt.c` (chain, CRL, CSR); writers.
- Signature schemes 0x0904–0x0906 (mldsa44/65/87) — **confirmed** in the IANA TLS SignatureScheme
  registry, reference `RFC-ietf-tls-mldsa-06` (approved, awaiting RFC number): pin draft -06 and
  switch the citation when the RFC is published. TLS 1.3 only.
- Incoming: ML-DSA-65 chain ≈ 11 KB+ fits `SSL_IN_CONTENT_LEN` 16384.
- **Outgoing:** TLS has no outgoing handshake fragmentation here; messages larger than
  `MBEDTLS_SSL_OUT_CONTENT_LEN` fail ("Record too large", `library/ssl_msg.c:2531`). ESP-IDF
  default is 4096 B, while one ML-DSA-65 certificate is ≈ 5.7 KB (ML-DSA-44 ≈ 4 KB). So on S3
  defaults the device can only be a **client with server-only ML-DSA auth**. Sending ML-DSA
  certificates (server role, or client cert in mutual auth) needs `OUT_CONTENT_LEN` ≥ the
  Certificate message size (≈ 8 KB for a 44 leaf, ≈ 12 KB for a 65 leaf + intermediate): P8 Kconfig
  warns/depends; RAM cost goes into §5.
- **Exit:** ssl-opt `tls13_mldsa{44,65}_{srv,mutual}` with enlarged `OUT_CONTENT_LEN`, plus
  `tls13_mldsa65_mutual_default_outlen` asserting a clean, diagnosable failure with 4096 B;
  x509 tests with OpenSSL-generated certs.

### Phase 6 – performance and whole-operation timing
- ESP-IDF bench app: cycles p50/p99/max over 1000 runs, internal heap peak, stack high-water,
  .text per option.
- Xtensa native backend only if ML-KEM-768 keygen+encaps p99 exceeds §5. What PIE can do,
  from the ESP32-S3 TRM v1.8, Chapter 1 (read 2026-12-04):
  - **ML-KEM NTT: feasible.** `EE.VMUL.S16`/`.U16` (§1.8.122) computes eight 16×16→32 products,
    shifts each right by `SAR[5:0]` and keeps the low 16 bits. `SAR`=0 gives the low half,
    `SAR`=16 the high half (the arithmetic-vs-logical question doesn't arise because only bits
    16–31 are kept). So Montgomery multiplication vectorises as
    `lo=VMUL(a,b)|SAR0; hi=VMUL(a,b)|SAR16; t=VMUL(lo,QINV)|SAR0; r=hi-VMUL(t,q)|SAR16`
    (exact, because Montgomery makes the low halves cancel), and Barrett uses `SAR`=26.
    `SAR` is one implicit register, so group multiplies by shift value.
  - Add/subtract: `EE.VADDS`/`VSUBS` **saturate**. Wraparound add/sub comes from the butterfly
    `EE.FFT.R2BF.S16` (§1.8.13: sums and differences of lane pairs), which fits NTT butterflies
    but fixes the lane interleaving. Saturating ops are safe only where coefficient bounds
    provably stay inside int16.
  - No 16-bit lane shifts (`EE.VSL.32`/`VSR.32` work on 32-bit lanes only); shift 16-bit lanes by
    multiplying by a power of two.
  - **ML-DSA: no help.** PIE has only 8-bit and 16-bit multipliers (§1.3); ML-DSA needs 32×32→64
    for q = 8 380 417. ML-DSA stays on the scalar core.
  - **Keccak: little help.** 128-bit AND/OR/XOR/NOT exist, but rotations only on 32-bit lanes with a
    single `SAR` per instruction, while Keccak rotates each lane by a different amount. Scalar
    Keccak stays.
  - 128-bit loads and stores silently clear the low 4 address bits (§1.5.3), so coefficient
    arrays must be 16-byte aligned (check mlkem-native's poly alignment, or copy).
  - Timing: §1.7 documents the 5-stage pipeline, interlocks and multiplier resource hazards; it
    does **not** state that execution time is independent of operand values. A PIE backend adds
    `EE.VMUL.S16`, `EE.FFT.R2BF.S16` and `VADDS/VSUBS` to the P6-early dudect kernel set.
  - Task switching (ESP-IDF v6.1.1 source, read 2026-12-04): PIE is Xtensa coprocessor 3,
    `cop_ai` (`components/xtensa/esp32s3/include/xtensa/config/tie.h`), with a 208-byte save area
    holding q0–q7, ACCX, QACC_H/L, SAR_BYTE, FFT_BIT_WIDTH and UA_STATE. The FreeRTOS port saves it
    **lazily**: `CPENABLE` is cleared on every switch (`portasm.S`), the next PIE instruction traps,
    and `_xt_coproc_exc` (`components/xtensa/xtensa_vectors.S`) stores the previous owner's state
    and loads the new owner's. The shift amount `SAR` is a core register saved in every interrupt
    frame (`XT_STK_SAR`). So PIE code is correct under preemption without extra work.
  - Consequences for a PIE backend:
    - On dual-core builds the first coprocessor use **pins the task to its current core for
      good** (`_frxt_coproc_exc_hook`). The TLS task gets pinned on its first PQ operation; the
      FPU already behaves this way.
    - Coprocessor instructions must not run in ISRs or the kernel (`xtensa_rtos.h`). PSA PQ calls
      from interrupt context are unsupported; document it.
    - The save area is reserved on **every** task's stack anyway (`XT_CP_SIZE`, `port.c`), so PIE
      adds no stack cost.
    - Secret hygiene: with lazy switching, the last PIE values stay in the hardware registers after
      the operation returns and may later be copied into the task's stack save area. On task
      deletion `_xt_coproc_release` (`xtensa_context.S`) only clears ownership; it does not wipe
      the registers. A task whose first PIE use finds no saved state gets the registers as they
      are. Rule: every PIE routine clears q0–q7, QACC and ACCX (`EE.ZERO.Q`, `EE.ZERO.QACC`,
      `EE.ZERO.ACCX`) before it returns.
- Whole-op CT: ML-KEM decaps valid vs invalid ct (24 h cap); ML-DSA sign with fixed message and
  `rnd`, comparing per-rejection-iteration time.
- **Exit:** §5 filled with measurements; each meets its threshold or has an owner waiver.

### Phase 7 – Hash-based signature verification
- PSA wiring of LMS/HSS verify; XMSS/XMSS^MT verify (RFC 8391); SLH-DSA-SHA2 verify (FIPS 205;
  first reassess integrating a maintained permissively licensed implementation).
- Benchmark ESP SHA accelerator vs software SHA-256 on these call patterns; use HW only if faster.
- **Exit:** ACVP SLH-DSA sigVer; RFC 8554/8391 vectors; verify p99 on S3 recorded.

### Phase 8 – ESP-IDF v6.1.1 integration (ESP-IDF repo, owner named)
- Concrete change: `components/mbedtls/CMakeLists.txt` driver loop (v6.1.1 line ~576,
  `foreach(subdir IN ITEMS builtin everest p256-m)`) and `add_dependencies` (~324) gain `pqcp`.
- Kconfig per algorithm (default off). PQ options conflict with `MBEDTLS_EXTERNAL_MEM_ALLOC`
  unless `SECURE_FLASH_ENC_ENABLED`, because that option sends every `mbedtls_calloc`, including
  key slots and handshake secrets, to PSRAM. New option "Place ML-DSA verify buffers in PSRAM"
  (`depends on SPIRAM_USE_CAPS_ALLOC || SPIRAM_USE_MALLOC`, default y). CMake lists for
  `drivers/pqcp`; packaging of the P2 allocator shim; debug-build assert `!esp_ptr_external_ram()`
  on every secret-class allocation; Kconfig help stating minimum
  stack for tasks doing TLS with PQ (main task default 3584 B is too small; document for
  `esp-tls`/`esp_http_client` users); unit-test app; `https_request` example with X25519MLKEM768.
- PSA key-slot count (`MBEDTLS_PSA_KEY_SLOT_COUNT`) and max concurrent handshakes reviewed for
  multi-share (≥ 3 extra volatile slots per handshake).
- Entropy: Kconfig help — PQ keygen/hedged signing use `psa_generate_random`; on S3 the HW RNG is a
  true RNG only with RF on or after `bootloader_random_enable()`; provisioning-time keygen must
  ensure one of these.
- (In **this fork**, not ESP-IDF:) `sbom.yml` / `tf-psa-crypto/sbom.yml` entries and licence
  notices for `mlkem-native`/`mldsa-native`.
- **Exit:** ESP-IDF CI builds esp32s3 with each option on/off; unit-test app passes on DevKit and
  on Espressif QEMU (functional only).

### Phase 9 – fuzzing (alongside, exit items for P3/P4/P5)
- `programs/fuzz` targets: hybrid key_share (client and server parse), ML-KEM `ek` import,
  ML-DSA SPKI/PKCS#8 parse, X.509 with ML-DSA, ML-DSA verify with malformed signatures.
- Seed corpora from ACVP/interop captures; nightly job, 1 CPU-hour per target.
- **Exit:** 7 consecutive nightly runs with no crash/ASan finding before P4/P5b close.

## 5. Budgets (thresholds are proposals for owner approval)

PSRAM policy (D3). ESP-IDF v6.1.1 encrypts PSRAM in hardware only when flash encryption is
enabled (`docs/en/security/security.rst`, `docs/en/api-guides/external-ram.rst`); the owner's
products run without it, so PSRAM is plaintext on an external chip:
- **PSRAM (when present):** ML-DSA verify working memory (public key, signature, message only).
- **Internal RAM only:** keys, seeds, expanded keys, keygen/sign/encaps/decaps working memory,
  KEM and TLS handshake secrets, and TLS record buffers (they hold decrypted application data).
- Enforced by the allocator's operation class, the Kconfig conflict above and the debug assert.
- Performance caveat: PSRAM shares the cache with flash, and working sets over ≈ 32 KB fall back
  to raw PSRAM speed and can evict cached code (`external-ram.rst`). Measure ML-DSA-87 verify
  (41 KB) from PSRAM in P6.
- If a product later turns on flash encryption, secret-class buffers may move to PSRAM (ESP-IDF
  states `MBEDTLS_EXTERNAL_MEM_ALLOC` is safe then); that is a Kconfig change, not a redesign.

| Operation (S3, 240 MHz) | Known today | Threshold |
|---|---|---|
| ML-DSA-44 keygen(PCT) / sign / verify, REDUCE_RAM heap | 36 192 / 32 448 / 22 464 B (+ 2 560 B expanded sk when loaded from seed) | heap ≤ 40 KB |
| ML-DSA-65 same | 50 048 / 44 768 (+ 4 032) / 30 720 B | heap ≤ 52 KB (tight) |
| ML-DSA-87 verify | 41 216 B | verify-only by default on S3 |
| ML-KEM-768 keygen(PCT) / encaps / decaps (mlkem-native `MLK_TOTAL_ALLOC_*`) | 15 552 (10 176 no PCT) / 13 248 / 14 336 B | heap ≤ 16 KB (tight with PCT); p99 ≤ 100 ms each |
| ML-KEM-1024 same | 22 400 (15 552) / 19 136 / 20 704 B | heap ≤ 24 KB; off by default on S3 (only for SecP384r1MLKEM1024) |
| `OUT_CONTENT_LEN` raise for sending ML-DSA certs | ≈ +4–8 KB per connection (×2 without dynamic buffers) | only when server/mutual ML-DSA enabled |
| Per-TLS-connection delta, hybrid + multi-share | measure (P4) | ≤ 8 KB over classical |
| Calling-task stack, single PQ crypto op (absolute) | `-fstack-usage` (P2/P3) | ≤ 8 KB |
| Calling-task stack, full TLS handshake with PQ (increment over classical) | measure (P4) | ≤ 2 KB |
| .text per option | measure (P6) | ML-KEM ≤ 30 KB, ML-DSA ≤ 40 KB |
| Free internal heap with Wi-Fi + 1 TLS session | measure baseline | ≥ 30 KB left |

## 6. Risks
| Risk | Mitigation |
|---|---|
| Licence contamination | §3 policy, mechanical scan, legal sign-off |
| Upstream diverges / lands ML-KEM | P0.5 backport, standing check, delta log |
| Upstream-experimental options change | Pinned commits, full rerun on bump |
| PQCP CT primitives leak on LX7 | P6-early gates P2 exit and P3 |
| RAM (ML-DSA-65 sign margin ≈ 3 KB) | Measure in P2; fall back to ML-DSA-44 default |
| Size-macro inflation | P5a decoupling + sizeof asserts |
| `draft-ietf-tls-mldsa` codepoints change | Pinned rev; interop tests decide |
| Prototype users | D2, migration note |
| Weak entropy at keygen (RF off) | P8 Kconfig note; provisioning check |
| ML-DSA cert sending blocked by 4096 B OUT_CONTENT_LEN | P5b scope + Kconfig dependency |
| ESP-IDF integration lag | P8 owner in ESP-IDF repo |

## 7. Test & CI
ACVP JSON→`.data` converter with test-hook entry points; suites in `tf-psa-crypto/tests/suites/`;
`all.sh` components `pqcp_full`, `pqcp_reduce_ram`, `pqcp_static_pool`, `pqcp_tls_hybrid`;
ASan/UBSan/Valgrind; ssl-opt IDs above; OpenSSL 3.5 in CI image; nightly fuzzing (P9);
provenance scan job (P0); ESP32-S3 DevKit runner for timing/CT, Espressif QEMU for functional.

## 8. Open items
Resolved 2026-12-04 (primary sources, read directly):
- PSA 1.5 encodings → table in Phase 1.
- Hybrid group codepoints → confirmed in IANA (Phase 4).
- `draft-ietf-tls-mldsa` revision → pin -06, registered by IANA (Phase 5b).
- PIE instruction behaviour → ESP32-S3 TRM v1.8 Chapter 1 (Phase 6): usable for ML-KEM, not ML-DSA
  or Keccak.
- Similarity-scan threshold → 32 raw tokens blocks, 20–31 reviewed. Calibration run
  47240301130 (2026-12-04) against wolfSSL `v5.9.4-stable` + `master` `f9473af`, 984 k tokens of
  clean code (mbedtls builtin crypto, mbedtls `library/`, mldsa-native, mlkem-native). Raw-token
  matches at ≥ 16 / 24 / 32 / 48: builtin 19 / 11 / 4 / 0; ssl 6 / 0 / 0 / 0; mldsa-native
  19 / 10 / 0 / 0; mlkem-native 92 / 12 / 0 / 0. Everything left at ≥ 20 is algorithm-forced
  (hash round macros, Poly1305 limbs, Keccak and NTT assembly). The 10-token proposal would have
  flagged 294 runs in mbedtls' own crypto. Re-run by pushing to `pqc-calibration`.
- PIE on context switch → ESP-IDF v6.1.1 FreeRTOS port saves it lazily as coprocessor 3; rules
  for a PIE backend in Phase 6.
- Upstream import list → Phase 0.5 (tree import, not cherry-picks), plus the driver-wrapper
  generation conflict.

Still open:
- None. Phase 0 is complete; Phase 0.5 may start.
