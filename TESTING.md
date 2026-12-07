# Testing Guide & Inventory (`pqblocks-sigstore-ml-dsa`)

## Prerequisites

- Python `>=3.11` with `cryptography>=50.0.1`
- Optional test dependencies: `pytest>=8.0.0`, `sigstore-models>=0.0.8`, `hypothesis>=6.100.0`
- Local PQC vector cache at `~/.cache/pqc-vectors/` (override with `PQC_VECTORS_DIR`) containing:
  - `ACVP-Server/gen-val/json-files/ML-DSA-sigVer-FIPS204`
  - `ACVP-Server/gen-val/json-files/ML-DSA-sigGen-FIPS204-tr1`
  - `wycheproof/testvectors_v1/mldsa_44_verify_test.json`
  - `wycheproof/testvectors_v1/mldsa_65_verify_test.json`
  - `wycheproof/testvectors_v1/mldsa_87_verify_test.json`

## Running the Test Suite

```bash
PYTHONPATH=src pytest -v
```

Run Wycheproof vector summary explicitly:

```bash
PYTHONPATH=src pytest -v -s tests/test_official_vectors.py
```

## Test Matrix

| Test File | Scope | Cases |
|---|---|---|
| `tests/test_core_ml_dsa_keygen.py` | Key generation across `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; invalid level rejection; PKCS#8 PEM round-trip | 3 |
| `tests/test_S2_sign_primitive.py` | Randomization, empty message/context, UTF-8 context, 16 MiB payload, type & `> 255`-byte context rejection | 10 |
| `tests/test_S3_verify_primitive.py` | Valid/tampered/truncated/empty signatures, cross-parameter rejection, wrong key, context mismatch | 17 |
| `tests/test_PEM_DER_SPKI_serialization.py` | SPKI DER/PEM, PKCS#8 DER/PEM, raw public key round-trips, FIPS 204 Table 2 sizes, malformed/wrong-type rejection | 22 |
| `tests/test_S5_jwk_serialization.py` | `kty: "AKP"` JWK round-trips, JSON serialization, missing/wrong field rejection | 9 |
| `tests/test_S6_x509_cert_envelope.py` | RFC 9881 self-signed X.509 certificates (`ML-DSA-44/65/87` OIDs, `KeyUsage`, signature verification, error paths) | 9 |
| `tests/test_Sigstore_DSSE_envelope_assembly.py` | DSSE v1 PAE & envelope assembly, `sigstore_models.intoto.Envelope` strict JSON parsing, negative input checks | 11 |
| `tests/test_S8_rekor_verification.py` | Rekor inclusion metadata schema validation, ISO 8601 UTC/`Z` timestamps, `logIndex` validation, `TypeError` guards | 16 |
| `tests/test_S9_cli_sign.py` | CLI `sign` subcommand (`--output`, stdout, `--context`, invalid level, missing key/artifact, invalid PEM) | 7 |
| `tests/test_CLI_verify_command.py` | CLI `verify` subcommand (valid envelope, missing file, `--rekor-log-id`, empty log ID) | 5 |
| `tests/test_S13_S14_S15.py` | `cryptography` hazmat interop, ML-DSA-65 p99 latency (`<= 15 ms`), wheel size (`<= 8 MB`), `py.typed` & reproducible build | 11 |
| `tests/test_security_and_validation.py` | Nested/duck-typed verifier guard, JWK `alg`/`crv`/`x`/`pub` checks, `dsse_pae`, CLI `sign` + `verify --public-key` E2E | 5 |
| `tests/test_acvp_vectors.py` | NIST ACVP `ML-DSA-sigVer-FIPS204` (45), `ML-DSA-sigGen-FIPS204-tr1` (180), keygen size compliance (4) | 229 |
| `tests/test_official_vectors.py` | Project Wycheproof verify sets (`180 + 210 + 241 = 631` individual vector checks across 4 test items) | 4 (631 vectors) |
| **Total** | | **362 pytest items (0 skipped)** |
