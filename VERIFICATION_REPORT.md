# Verification Report (`pqblocks-sigstore-ml-dsa`)

## 1. Package Identity

| Field | Value |
|---|---|
| Distribution Name | `pqblocks-sigstore-ml-dsa` |
| Import Package | `pqblocks_sigstore_ml_dsa` |
| Version | `0.1.0` |
| CLI Command | `pqblocks-sigstore-ml-dsa` |
| Cryptographic Backend | `cryptography==51.0.1` (`cryptography.hazmat.primitives.asymmetric.mldsa`) |
| Python Runtime | `3.14.10` (requires `>=3.11`) |
| Repository | `https://github.com/PQBlocks/sigstore-ml-dsa` |

## 2. Verification Summary

- **Full Pytest Suite**: `362 passed` in `6.75s` (`0 failed`, `0 skipped`).
- **NIST ACVP FIPS 204 Vectors**:
  - `ML-DSA-sigVer-FIPS204` (external, pure): `45 / 45` passed.
  - `ML-DSA-sigGen-FIPS204-tr1` (external, pure, seed-backed): `180 / 180` passed.
- **Project Wycheproof ML-DSA Vectors**:
  - `mldsa_44_verify_test`: `180 / 180` passed.
  - `mldsa_65_verify_test`: `210 / 210` passed.
  - `mldsa_87_verify_test`: `241 / 241` passed.
  - **Total Wycheproof**: `631 / 631` passed.
- **Interoperability**:
  - `cryptography` hazmat `MLDSA44/65/87` cross-sign and cross-verify passed for all 3 levels.
  - `sigstore-models` (`intoto.Envelope.from_json`) strict schema parse passed for assembled DSSE envelopes.
- **Packaging & Reproducibility**:
  - Wheel (`pqblocks_sigstore_ml_dsa-0.1.0-py3-none-any.whl`) built at fixed `SOURCE_DATE_EPOCH` with byte-identical entries (`14,042` bytes `<= 8 MiB`), includes `py.typed` PEP 561 marker, and imports cleanly from the wheel zip without `src/` shadowing.
- **Performance**:
  - `MLDSA65_msg0`: wrapper p99 `0.117 ms` vs baseline p99 `0.121 ms` (`<= 15 ms`).
  - `MLDSA65_msg1024`: wrapper p99 `0.164 ms` vs baseline p99 `0.126 ms` (`<= 15 ms`).

## 3. Scope Boundaries & Honest Limitations

- **No FIPS 140-3 Certification Claim**: This wrapper is not FIPS 140-3 certified; it is protocol glue over `cryptography`'s OpenSSL ML-DSA implementation.
- **Offline Rekor Check**: `verify_rekor_inclusion` validates DSSE envelope shape and Rekor entry metadata (`uuid`, `integratedTime`, `logIndex`); it does not make network calls to Rekor or verify ECDSA SET / RFC 6962 Merkle proofs.
- **CLI Verification**: `pqblocks-sigstore-ml-dsa verify` checks DSSE JSON structure and payload-to-artifact bytes by default; pass `--public-key` (SPKI PEM/DER) and optional `--context` to enforce cryptographic ML-DSA signature verification.
