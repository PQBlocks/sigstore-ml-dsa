# Changelog

All notable changes to `pqblocks-sigstore-ml-dsa` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-07

### Added
- `MLDSASigner` and `MLDSACertificateVerifier` wrapping `cryptography.hazmat.primitives.asymmetric.mldsa` (`cryptography>=50.0.1`) for FIPS 204 ML-DSA-44, ML-DSA-65, and ML-DSA-87.
- Key serialization across SPKI PEM/DER, PKCS#8 PEM/DER, raw FIPS 204 public keys, and `kty: "AKP"` JWK dictionaries with strict validation of `alg`, `crv`, `x`/`pub`, and base64url encoding.
- DSSE v1 Pre-Authentication Encoding (`dsse_pae`) and envelope assembly (`assemble_dsse`) interoperable with `sigstore-models` `intoto.Envelope`.
- RFC 9881 X.509 self-signed certificate builder (`build_certificate`) supporting `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.
- Structural Rekor inclusion metadata verifier (`verify_rekor_inclusion`).
- CLI (`pqblocks-sigstore-ml-dsa sign` and `verify` with optional `--public-key` cryptographic verification and `--context`).
- PEP 561 `py.typed` marker and reproducible wheel packaging.
- Comprehensive test suite covering NIST ACVP FIPS 204 (`sigVer` / `sigGen`), Project Wycheproof (`mldsa_{44,65,87}_verify_test`), `cryptography` interop, `sigstore-models` DSSE interop, X.509 certificate building, and CLI end-to-end workflows.
