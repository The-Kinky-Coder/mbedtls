# PQC provenance register

This file lists every allowed input for the post-quantum work in `pqc-esp32s3-plan.md`. Rules are
in §3 of the plan. Anything not listed here is not an allowed input: add it here, in its own PR,
before using it.

Pins resolved and hashes taken on 2026-12-04. A document's SHA-256 is of the file as served from
the URL. Re-download it and compare before relying on it; a mismatch means the publisher changed
the file, so re-review it and update the pin.

## Specifications

| Input | URL | SHA-256 | Bytes |
|---|---|---|---|
| FIPS 202 (SHA-3, SHAKE) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf | `1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e` | 1459683 |
| FIPS 203 (ML-KEM) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf | `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` | 1252341 |
| FIPS 204 (ML-DSA) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf | `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` | 3291746 |
| FIPS 205 (SLH-DSA) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf | `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d` | 1055752 |
| SP 800-208 (stateful hash-based signatures) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf | `9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f` | 872986 |
| RFC 8554 (LMS) | https://www.rfc-editor.org/rfc/rfc8554.txt | `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055` | 135954 |
| RFC 8391 (XMSS) | https://www.rfc-editor.org/rfc/rfc8391.txt | `1c9af7d63cd9ba38f6be8c72bb91f56d83fcce8e158c6da89782df727130106e` | 155770 |
| RFC 9881 (ML-DSA in X.509) | https://www.rfc-editor.org/rfc/rfc9881.txt | `20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2` | 229857 |
| RFC 10024 (PQ/T hybrid key agreement for TLS) | https://www.rfc-editor.org/rfc/rfc10024.txt | `5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe` | 21016 |
| draft-ietf-tls-mldsa-06 (ML-DSA in TLS 1.3) | https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.txt | `757d524c02e6753fcb3645cfb443e0a3d2d7533ff4000d80f4349080a1c4a587` | 12243 |
| PSA Certified Crypto API 1.5.0 (IHI 0086) | https://arm-software.github.io/psa-api/crypto/1.5/IHI0086-PSA_Certified_Crypto_API-1.5.0.pdf | `15a8af4441e59e318779ec2df6bf8fc8a1865d3d9d3f261e54776caed9b6fe83` | 2520421 |
| ESP32-S3 Technical Reference Manual v1.8 | https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf | `4484bf8a69035ec42a731c58c64ada6fbd1f1618c5559409f134d9ea083f444f` | 15215232 |

The PSA 1.5 HTML pages at https://arm-software.github.io/psa-api/crypto/1.5/ are the same
release; their source is `docs/crypto/1.5/` on the `gh-pages` branch of
`ARM-software/psa-api`, last changed in commit `0790006196d939db9fccefbf72b65426a1fd88bb`.

## Source code

| Input | Repository | Pin | Licence |
|---|---|---|---|
| TF-PSA-Crypto v1.3.0 | https://github.com/Mbed-TLS/TF-PSA-Crypto | tag `v1.3.0` → commit `1161f3fc92b07e4d9f88a80ea735891de20308a7` | Apache-2.0 OR GPL-2.0-or-later (same as this repo) |
| ↳ constant-time Xtensa path | same | `d8c6d0f7556248e0fa3250119f04908a5ab66ec6`, `0daa3ab4c23ad2e6e12adac8f250b276577a46dc`, `49b8de4056b92e5d5a49cab630816875961e0a53`, `263ed9a82162271cd5324146113ccd0220e93bda`, `40e3f4d82d2be85d6261d70f3ce12c3405e20de2` | same |
| ↳ Spectre-v1 mitigation (optional) | same | `7380b26aa763a54b363fb5c4d145ad9bc7d88375` | same |
| mldsa-native | https://github.com/Mbed-TLS/mldsa-native (Mbed TLS fork of `pq-code-package/mldsa-native`; the submodule URL in TF-PSA-Crypto v1.3.0) | `5772b4f4a0105694b1203abb582273f78fa951b7`, on branch `development` (the submodule commit at TF-PSA-Crypto v1.3.0) | Apache-2.0 OR ISC OR MIT; `LICENSE` blob `5fd3c1b13522c1ddb995a3c71b0c9b8a59df2c07` |
| mlkem-native | https://github.com/pq-code-package/mlkem-native | tag `v2.1.0` → commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e` | Apache-2.0 OR ISC OR MIT for `mlkem/*` and `dev/*`; `LICENSE` blob `79c71b1fdcc53cc17b1df99a0f4d4d48121ac174` |
| ACVP test vectors | https://github.com/usnistgov/ACVP-Server, `gen-val/json-files/` only | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (release `v1.1.0.44`) | NIST public data |

Notes:
- Only the files that `LICENSE` puts under the Apache-2.0 OR ISC OR MIT choice may be vendored
  from mldsa-native and mlkem-native. Test helpers under other terms (`test/notrandombytes/*`)
  stay out of the tree.
- mldsa-native `v2.1.0` exists upstream at `pq-code-package` (2026-11-26). Phase 2 decides whether to move past the
  upstream-vendored commit; until then the pin above stands.
- mlkem-native is re-checked at Phase 3 start: newest release, and whether upstream
  TF-PSA-Crypto has vendored it first (then upstream's pin wins).

## Scan reference (not an allowed input)

The similarity-scan job (plan §3, item 4) compares against wolfSSL. This is the only place that
code may exist, inside the job's container; it is never an input to authors.

| Reference | Repository | Pin |
|---|---|---|
| wolfSSL latest release | https://github.com/wolfSSL/wolfssl | tag `v5.9.4-stable` → commit `3c5eead44904df64e6a5a1f4ebdce377d35a849a` |
| wolfSSL `master` | same | fetched at run time; the job logs the commit it scanned |

## Changing this file

- One input per PR, giving URL, pin, SHA-256 (documents) or commit (code), licence, and why it
  is needed.
- Reviewed by the attestation maintainer (plan §3, item 5).
- Never add wolfSSL, its forks, or any code derived from them as an allowed input.
