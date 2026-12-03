# Plan: Independent post-quantum implementation for ESP32-S3 (wolfSSL-PQC feature parity)

Status: DRAFT v2 · Date: 2026-12-03 · Branch: `claude/modest-volta-t3eoz9`

Changes v1→v2: removed non-existent "restartable sign hooks"; added pk layer phase, TLS hybrid
handshake-state redesign, RAM/flash budget table, PSRAM secrets policy, ESP-IDF integration
phase, SLH-DSA go/no-go, measurable exits, dependency graph and per-phase effort; hybrid KEX now
cites RFC 10024 (published 2026-08) instead of the draft.

## 0. Scope, provenance model, and the decision to make first

**Goal:** give this Espressif fork (Mbed TLS 4.1.1 / TF-PSA-Crypto 1.1.1) the post-quantum
*capabilities* wolfSSL ships, with zero wolfSSL-derived content.

**Why:** wolfSSL is GPLv3 from 5.8.2 (July 2025) onward, commercial otherwise. This repo is
`Apache-2.0 OR GPL-2.0-or-later`. Any wolfSSL-derived line would put every ESP-IDF product
linking this library under GPLv3 obligations.

**Decision D1 (owner, before Phase 1):**

| Option | What we write | Crypto risk | Effort (excl. Phase 8) |
|---|---|---|---|
| **A (recommended)** Integrate permissively licensed, formally checked PQCP code (`mlkem-native`, `mldsa-native`: Apache-2.0 OR ISC OR MIT, C90, CBMC memory-safety proofs) + write glue, PSA, pk, X.509, TLS, platform code; hash-based schemes from spec | Low; matches upstream TF-PSA-Crypto, which already vendors `mldsa-native` | ≈ 30–40 engineer-weeks |
| B | Every primitive from FIPS text | High (side channels, NTT/sampling bugs) | + ≈ 20–30 engineer-weeks, plus external review |

Effort numbers are my estimates for one engineer familiar with Mbed TLS internals; they are
not measured and should be re-baselined after Phase 2. The plan below assumes **A**.

With A, no wolfSSL input exists anywhere in the chain, so this is an
**independent-implementation policy**, not a two-team clean room. That is cheaper and sufficient.

## 1. Verified starting point (checked in this tree)

| Item | State | Evidence |
|---|---|---|
| ML-DSA | `mldsa-native` vendored, **not wired to PSA** (15-line stub driver). Only level 87 instantiated. Experimental flags `TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED`, `..._87_ENABLED` | `tf-psa-crypto/drivers/pqcp/src/*`, `include/psa/crypto_config.h:2013-2045` |
| mldsa-native config | `MLD_CONFIG_NO_RANDOMIZED_API` set (driver must supply `rnd`); `MLD_CONFIG_REDUCE_RAM`, `MLD_CONFIG_CUSTOM_ALLOC_FREE` exist but are marked **[EXPERIMENTAL]**; `MLD_CONFIG_SERIAL_FIPS202_ONLY` exists; x4 path compiled out under REDUCE_RAM; **no** restartable/yield API | `pqcp-config.h:61`, `mldsa_native_config.h:445,635,681`, `src/poly.h:246` |
| ML-KEM, PSA PQC IDs, `psa_encapsulate` | Absent | grep of `tf-psa-crypto/include` |
| SHA-3/SHAKE | Present; SHAKE `finish` may be called repeatedly | `drivers/builtin/include/mbedtls/private/sha3.h:125-127` |
| LMS | `extras/lms.c`, `lmots.c`; verify on, sign behind `MBEDTLS_LMS_PRIVATE` | `crypto_config.h:762-785` |
| pk layer | `extras/pk.c, pk_wrap.c, pkparse.c, pkwrite.c, pk_ecc.c, pk_rsa.c` – no PQ types | `ls tf-psa-crypto/extras` |
| TLS 1.3 key exchange state | single `xxdh_psa_privkey`, `xxdh_psa_peerkey[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE]`, `premaster[MBEDTLS_PREMASTER_SIZE]` – ECDH-only shape | `library/ssl_misc.h:757-762, 946` |
| ESP accelerators | hooks hand-patched in `core/psa_crypto_driver_wrappers.h`; drivers live in ESP-IDF `components/mbedtls/port/psa_driver/` | lines 51-111; HEAD f5c9188 |
| ESP-IDF defaults (master) | main task stack 3584 B; task WDT 5 s | `esp_system/Kconfig` on GitHub |

## 2. Target feature set (wolfSSL public product pages used only as a checklist)

| Feature | Priority on S3 |
|---|---|
| ML-KEM-768 (+1024 for P-384 hybrid; 512 optional) – FIPS 203 | **P1** |
| TLS 1.3 `X25519MLKEM768` (first), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` – RFC 10024 | **P1** |
| ML-DSA-44/65 verify, then sign; 87 verify – FIPS 204; X.509 (RFC 9881); TLS 1.3 auth (`draft-ietf-tls-mldsa`) | **P2** |
| LMS/HSS verify via PSA (code exists) | P2 |
| XMSS/XMSS^MT verify – RFC 8391 | P3 |
| SLH-DSA-SHA2 **verify** – FIPS 205; signing only after go/no-go (§4 Phase 7) | P3 |
| Falcon/FN-DSA, FrodoKEM, HQC | Out of scope |

## 3. Provenance policy (Phase 0, gates Phase 1)

1. **Allowed inputs**, pinned in `docs/proposed/pqc-provenance.md` (URL + version/commit + SHA-256):
   FIPS 202/203/204/205, SP 800-208, RFC 8554, RFC 8391, RFC 9881, RFC 10024,
   `draft-ietf-tls-mldsa` (pinned revision), PSA Certified Crypto API 1.4 PQC Extension (final,
   2026-01-28), NIST ACVP vectors, `mlkem-native`/`mldsa-native` (pinned commit + LICENSE copy),
   ESP32-S3 TRM/datasheet.
2. **Forbidden:** wolfSSL source, history, patches, and derived forks. Espressif distributes a
   wolfSSL component, so exposure is plausible: authors with wolfSSL PQC source exposure may review
   protocol code but do not author crypto/glue code. **Enforcer:** the designated maintainer reviewer
   (named in the provenance file) checks each PR's attestation line.
3. Commits: DCO sign-off (repo uses `dco.txt`) + `Spec-Ref:` trailer.
4. Attestations kept by a named custodian (owner's legal/compliance contact) outside the repo.
5. **Legal sign-off of this policy before Phase 1.** This plan is not legal advice.

Exit: provenance file merged with named reviewer and custodian; D1 answered; legal OK recorded.

## 4. Phases

Dependency graph:
```
P0 ─► P1 ─┬─► P2 (ML-DSA) ─► P5a (pk) ─► P5b (X.509/TLS auth)
          ├─► P3 (ML-KEM) ─► P4 (TLS hybrid)
          └─► P7 (hash-based)
P2/P3 ─► P6-early (CT multiply check)      P8 (ESP-IDF) runs alongside from P2 on
P4,P5b ─► P6 (perf/tuning)
```

### Phase 1 – PSA API surface (≈ 3 wk)
- Add exact PSA 1.4 PQC Extension identifiers to `include/psa/crypto_values.h`, `crypto_sizes.h`:
  ML-DSA (`PSA_KEY_TYPE_ML_DSA_KEY_PAIR` 0x7002, public key, `PSA_ALG_ML_DSA` 0x06004400,
  `PSA_ALG_DETERMINISTIC_ML_DSA` 0x06004500, HashML-DSA variants), ML-KEM
  (`PSA_KEY_TYPE_ML_KEM_KEY_PAIR` 0x7004, public 0x4004, `PSA_ALG_ML_KEM` 0x0c000200),
  **and** the LMS/HSS, XMSS/XMSS^MT, SLH-DSA identifiers Phase 7 needs. All values are re-copied
  from the spec PDF during implementation; the numbers here came from search snippets of it.
- `psa_encapsulate()` / `psa_decapsulate()` in core + driver dispatch in
  `core/psa_crypto_driver_wrappers.h`.
- `PSA_WANT_*` symbols, config adjust/check rules.
- Size-macro guard: `PSA_EXPORT_PUBLIC_KEY_MAX_SIZE` must **not** grow when only ML-KEM/ML-DSA
  are enabled for TLS — see P4 buffer split — because it sizes buffers across pk/x509/TLS.
- Upstream discipline: spec-exact names/encodings; changes outside `drivers/pqcp/` logged in
  `docs/proposed/pqc-upstream-delta.md`; re-check against upstream before each `sync_mbedtls.sh`.
- **Exit:** (a) `tests/scripts/all.sh` component set used by this fork's CI passes unchanged;
  (b) with all PQ options off, `size` on `libtfpsacrypto.a`/`libmbedtls.a` for
  `configs/` reference config shows **0 B** .text/.data delta; (c) new APIs return
  `PSA_ERROR_NOT_SUPPORTED` with no driver (new test cases).

### Phase 2 – ML-DSA driver (≈ 5 wk)
- Instantiate 44/65/87 in `wrap_mldsa_native.h` (multilevel build already configured).
- `drivers/pqcp/src/psa_crypto_mldsa.c`: keygen, import/export (seed form per PSA), sign/verify
  through `psa_sign_message`/`psa_verify_message` (pure ML-DSA is message-only; context string
  per PSA spec), HashML-DSA through hash API, hedged signing with `rnd` from
  `psa_generate_random` into the internal API (randomized API is disabled in `pqcp-config.h`).
- FIPS-202: bring-your-own mapping to `mbedtls_sha3_*`, with `MLD_CONFIG_SERIAL_FIPS202_ONLY`
  (no hand-written x4). Exactly one Keccak in the image; pick the faster on target in P6.
- ESP defaults: `MLD_CONFIG_REDUCE_RAM` + `MLD_CONFIG_CUSTOM_ALLOC_FREE` → internal-RAM allocator
  (§5 PSRAM policy). Both are upstream-experimental: pin commit, re-run all tests on every bump.
- **Early CT gate (P6-early, ≈ 1 wk, on silicon):** dudect on Xtensa LX7 `MULL`/`MULUH`/`MULSH`
  with secret-class operands; pass = |t| < 4.5 after 10^7 measurements per pair of classes.
  Failure blocks P3+ until a constant-time multiply backend is designed.
- **Exit:** ACVP ML-DSA keyGen/sigGen/sigVer (all three levels) pass on host; vendored KAT
  (`META.yml` `kat-sha256`) matches; on S3: sign/verify pass with calling task stack ≤ 8 KB and
  heap within §5 table.

### Phase 3 – ML-KEM (≈ 4 wk)
- Vendor `mlkem-native` (pinned tag) to `drivers/pqcp/mlkem-native/`, shared config file
  (zeroize, namespace, BYO FIPS-202, allocator).
- PSA driver: keygen (seed `d||z` storage), import with FIPS 203 §7.2 encapsulation-key modulus
  check and §7.3 decapsulation-key hash check, export, encapsulate, decapsulate.
- Persistent storage: confirm seed-form key size fits ESP-IDF ITS/NVS entry limits; test
  persistent ML-KEM/ML-DSA keys round-trip.
- **Exit:** ACVP ML-KEM keyGen/encapDecap + validation vectors pass; malformed ciphertext yields
  the implicit-rejection key; invalid imports rejected (new negative tests).

### Phase 4 – TLS 1.3 hybrid key exchange (≈ 6 wk)
Groups (RFC 10024): `SecP256r1MLKEM768` 0x11EB, `X25519MLKEM768` 0x11EC,
`SecP384r1MLKEM1024` 0x11ED — confirm against the IANA registry when coding.
Component order per RFC: ML-KEM first for X25519MLKEM768, ECDH first for the two NIST groups.

**Handshake-state redesign** (own work item, not "encode/decode"):
- Client: two private keys (ECDH key + ML-KEM decapsulation key); new fields beside
  `xxdh_psa_privkey`; share = 1216 B for X25519MLKEM768 (1184 ML-KEM ek + 32).
- Server: no ML-KEM keygen; `psa_encapsulate` to the client's ek → ciphertext 1088 B
  (+ ECDH share) in ServerHello.
- Shared secrets: encapsulate/decapsulate produce a key object; give it a policy that allows
  derivation (or export) so ECDH‖ML-KEM (order per RFC) feeds the existing TLS 1.3 key schedule.
  Resize `premaster` / introduce a hybrid secret buffer rather than growing `MBEDTLS_PREMASTER_SIZE`
  for every build.
- Separate `peerkey` buffer for hybrid shares so `PSA_EXPORT_PUBLIC_KEY_MAX_SIZE` and
  every handshake struct don't grow when PQ is off.
- HRR: destroy both keys and regenerate for the selected group; cleanup on every abort path.
- Check `MBEDTLS_SSL_OUT_CONTENT_LEN`/ESP-IDF variable-buffer config against ClientHello size.
- Policy: groups off by default; when enabled, `X25519MLKEM768` preferred, classical fallback.

**Exit:** new `ssl-opt.sh` tests (IDs `tls13_hybrid_<group>_{cli,srv}`, `_hrr`, `_fallback`,
`_bad_ct`, `_bad_share_len`) pass against OpenSSL ≥ 3.5 in both roles; prerequisite: add
OpenSSL 3.5 to the CI docker image.

### Phase 5a – pk layer for ML-DSA (≈ 3 wk)
- New PSA-backed pk type in `extras/pk.c`, `pk_wrap.c`, `pk_internal.h`; SPKI and private-key
  parse/write in `pkparse.c`, `pkwrite.c`; `mbedtls_pk_verify_ext`/sign dispatch that calls
  `psa_{sign,verify}_message` (no pre-hash) for pure ML-DSA.
- **Exit:** pk test suite additions round-trip DER/PEM keys; sign/verify through pk.

### Phase 5b – X.509 and TLS 1.3 authentication (≈ 4 wk)
- RFC 9881 OIDs id-ML-DSA-44/65/87 = 2.16.840.1.101.3.4.3.17/.18/.19 in `library/x509_oid.c`;
  every x509 path that hashes then verifies (`x509_crt.c` chain verify, CRL, CSR) branches to
  message-based verify; writers in `x509write_crt.c`, `x509write_csr.c`.
- TLS signature schemes mldsa44/65/87 = 0x0904/0x0905/0x0906 (draft; pin revision), TLS 1.3 only;
  CertificateVerify signs the transcript-derived content as a message.
- Size: ML-DSA-65 sig 3309 B, pk 1952 B ⇒ 2-cert chain ≈ 11 KB+; document minimum
  `MBEDTLS_SSL_IN_CONTENT_LEN`.
- **Exit:** ssl-opt IDs `tls13_mldsa{44,65}_{srv,mutual}`, chain-validation unit tests with
  OpenSSL-generated certs.

### Phase 6 – ESP32-S3 performance (≈ 4 wk, measurement first)
- Bench app (ESP-IDF) recording cycles, peak heap (internal), stack high-water, .text per option.
- Choose Keccak (mbedtls `sha3.c` vs bundled). Xtensa native backend via mlkem-native's documented
  `native/api.h` hooks **only** if keygen+encaps for ML-KEM-768 exceeds the §5 time target.
  PIE SIMD applicability needs the TRM PIE chapter read first (not yet verified).
- Re-run dudect on ML-KEM decaps (valid vs invalid ct) and ML-DSA sign (fixed vs random key),
  same threshold as P6-early.
- **Exit:** §5 table filled with measured numbers, each ≤ threshold or an explicit waiver.

### Phase 7 – Hash-based signatures (≈ 5 wk)
- PSA wiring for existing LMS/HSS verify.
- XMSS/XMSS^MT verify from RFC 8391.
- SLH-DSA-SHA2 verify from FIPS 205 (reassess first whether a permissively licensed, maintained
  implementation exists to integrate instead).
- **Go/no-go for SLH-DSA sign:** measure SHA2-128s sign on S3; sign is enabled only if
  ≤ 4 s (under the 5 s task WDT) or callers accept documented WDT handling. Separately
  benchmark ESP SHA accelerator vs software SHA-256 for SLH-DSA's many short-input calls; route
  to hardware only if measured faster.
- **Exit:** ACVP SLH-DSA sigVer, RFC 8554/8391 vectors pass.

### Phase 8 – ESP-IDF component integration (≈ 3 wk, ESP-IDF repo, runs alongside)
- `components/mbedtls/Kconfig` options per algorithm (default off), CMake source lists for
  `drivers/pqcp`, allocator hook to `heap_caps_malloc(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT)`,
  unit-test app, example (`https_request` with X25519MLKEM768).
- **Exit:** ESP-IDF CI builds esp32s3 with each option on/off; unit-test app passes on DevKit.

## 5. Budgets and policies

**PSRAM policy:** secret keys, seeds, and PQ working buffers are allocated from internal RAM only.
PSRAM contents are not protected unless flash encryption is on; the allocator hook refuses PSRAM.

| Operation (S3, 240 MHz) | Peak alloc from mldsa-native table (REDUCE_RAM) | Threshold (pass/fail) |
|---|---|---|
| ML-DSA-44 keygen (PCT) / sign / verify | 36 192 / 32 448 / 22 464 B | heap ≤ 40 KB |
| ML-DSA-65 keygen (PCT) / sign / verify | 50 048 / 44 768 / 30 720 B | heap ≤ 52 KB; verify ≤ 32 KB |
| ML-DSA-87 keygen / sign / verify | 66 336 / 59 104 / 41 216 B | verify only on S3 by default |
| ML-KEM-768 keygen / encaps / decaps | measure in P3 | heap ≤ 16 KB, time ≤ 100 ms each |
| Per-TLS-connection delta (hybrid on) | measure in P4 | ≤ 8 KB over classical |
| .text per option | measure in P6 | ML-KEM ≤ 30 KB, ML-DSA ≤ 40 KB |
| Calling task stack | — | ≤ 8 KB for all ops |
| Baseline | measure free internal heap with Wi-Fi + 1 TLS session | PQ must leave ≥ 30 KB free |

Thresholds are proposals to be accepted by the owner; numbers marked "measure" are unknown today.

## 6. Risks

| Risk | Mitigation |
|---|---|
| Licence contamination | §3 policy, enforcer, legal sign-off before P1 |
| Upstream adds PQC differently → conflicts | Spec-exact API, delta log, isolation in `drivers/pqcp` |
| Upstream-experimental config options (REDUCE_RAM, CUSTOM_ALLOC) change | Pin commits; full test rerun on bump |
| LX7 multiply not constant-time | P6-early gate before P3 |
| RAM pressure (keygen > sign) | Table §5, ML-DSA-87 verify-only default |
| SLH-DSA sign exceeds WDT | Verify-only default; measured go/no-go |
| ML-DSA TLS draft codepoints change | Pin revision; interop tests decide |
| ESP-IDF integration lag | P8 runs in parallel with an owner in the ESP-IDF repo |

## 7. Test & CI
- ACVP JSON → `.data` converter script; new suites under `tf-psa-crypto/tests/suites/`.
- `all.sh` components: `pqcp_full`, `pqcp_reduce_ram`, `pqcp_tls_hybrid`; ASan/UBSan/Valgrind.
- ssl-opt IDs listed in P4/P5b; OpenSSL 3.5 in CI image.
- On-target: ESP32-S3 DevKit runner (QEMU-for-S3 not verified).

## 8. Open items (verify before the phase that needs them)
- PSA 1.4 PQC encodings from the PDF (P1). IANA confirmation of 0x11EB/EC/ED (P4).
- `draft-ietf-tls-mldsa` revision to pin (P5b). PIE instruction semantics (P6).
- Minimum ESP-IDF version with Mbed TLS 4.x (master has `MBEDTLS_VER_4_X_SUPPORT`; v6.1 notes
  mention the 4.1.0 upgrade; older lines not checked) (P8).
