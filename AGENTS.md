# AI & Contributor Guidelines (`pqblocks-sigstore-ml-dsa`)

## Architecture & Scope

- **Package**: `pqblocks-sigstore-ml-dsa` (import: `pqblocks_sigstore_ml_dsa`, CLI: `pqblocks-sigstore-ml-dsa`).
- **Cryptographic backend**: Delegates all FIPS 204 ML-DSA math to `cryptography.hazmat.primitives.asymmetric.mldsa` (`cryptography>=50.0.1`). Never re-implement ML-DSA polynomial arithmetic, NTT, or sampling in Python.
- **Typed public surface**: Preserve PEP 561 `py.typed` coverage and explicit error types (`SerializationError`, `DSSEEnvelopeError`, `ValueError`, `TypeError`).

## Verification & Testing Standards

1. Run the full test suite before every commit:
   ```bash
   PYTHONPATH=src pytest -v
   ```
2. Official test vectors (NIST ACVP `ML-DSA-sigVer-FIPS204`, `ML-DSA-sigGen-FIPS204-tr1`, and Project Wycheproof `mldsa_{44,65,87}_verify_test`) load from `~/.cache/pqc-vectors/` (or `PQC_VECTORS_DIR`). Zero vector tests may be skipped.
3. Never claim FIPS 140-3 certification for this wrapper; state clearly that it is conformance-verified protocol glue over `cryptography`.

## Contact

- Maintainer: Govind Dubey (`@MrGovindDubey`, `govinddubeycse+pqblocks@gmail.com`)
