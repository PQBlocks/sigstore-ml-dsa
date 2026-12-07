# Security Notes & Threat Model (`pqblocks-sigstore-ml-dsa`)

## 1. Cryptographic Delegation & Validation Status

- **Backend**: All FIPS 204 ML-DSA key generation, signing, and verification primitives delegate directly to `cryptography.hazmat.primitives.asymmetric.mldsa` (`cryptography>=50.0.1`, OpenSSL 3.5+ ML-DSA implementation). No ML-DSA lattice arithmetic, NTT, or rejection sampling is implemented in Python.
- **FIPS Posture**: This Python wrapper is **not FIPS 140-3 certified**. It is conformance-verified against NIST ACVP FIPS 204 (`ML-DSA-sigVer-FIPS204`, `ML-DSA-sigGen-FIPS204-tr1`) and Project Wycheproof (`mldsa_{44,65,87}_verify_test`) test vectors.

## 2. Side-Channel & Memory Safety Considerations

- Signing and verification execute in native OpenSSL C routines exposed through `cryptography`'s Rust/CFFI bindings.
- Python `bytes` objects holding unencrypted PKCS#8 DER/PEM private keys (`private_key_der()`, `private_key_pem()`, `private_key_to_jwk()`) are immutable Python objects managed by CPython garbage collection; deterministic memory zeroization is not guaranteed in pure Python. Prefer hardware/HSM-backed signing or short-lived ephemeral keys where strict key-zeroization guarantees are required.
- Always store serialized private keys with restrictive filesystem permissions (`0600`) or external KMS encryption.

## 3. Input Validation & Fail-Closed Guarantees

| Surface | Validation Behavior | Failure Mode |
|---|---|---|
| `MLDSASigner.__init__` / `MLDSACertificateVerifier.__init__` | Enforces genuine `cryptography` hazmat ML-DSA key objects (rejects duck-typed or nested wrappers) | `TypeError` |
| `sign()` / `verify()` | Enforces `bytes`/`bytearray` payloads and FIPS 204 `<= 255`-byte domain-separation context | `TypeError` / `ValueError` |
| `verify()` | Invalid, tampered, truncated, wrong-key, or wrong-context signatures never leak hazmat exceptions | Returns `False` |
| PEM / DER / Raw loaders | Rejects truncated, malformed, non-ML-DSA, or private-as-public PEM inputs | `SerializationError` |
| JWK loaders (`AKP`) | Strictly validates `kty == "AKP"`, base64url encoding, `alg`, `crv`, and `x`/`pub` consistency against decoded key level | `SerializationError` |
| `assemble_dsse()` / `dsse_pae()` | Rejects non-bytes payload/signature or empty `payloadType`/signature | `DSSEEnvelopeError` |

## 4. Rekor & CLI Verification Boundaries

- **`verify_rekor_inclusion(envelope, rekor_entry)`**: Performs offline structural and schema validation of the DSSE envelope (`payloadType`, non-empty `signatures[].sig`) and Rekor entry metadata (`uuid`, ISO 8601 `integratedTime`, positive integer `logIndex`). It does **not** perform live network requests to Rekor, verify ECDSA Signed Entry Timestamps (SET), or recompute RFC 6962 Merkle tree inclusion proofs.
- **CLI `verify`**: Without `--public-key`, `verify` validates envelope JSON syntax, DSSE envelope structure, artifact-to-payload byte equality, and optional `--rekor-log-id` format. Pass `--public-key` (SPKI PEM or DER) and optional `--context` to perform cryptographic ML-DSA signature verification in the CLI.
- **X.509 `build_certificate`**: Constructs RFC 9881 self-signed certificates (`id-ml-dsa-44`, `id-ml-dsa-65`, `id-ml-dsa-87`); callers are responsible for Fulcio/PKIX trust-chain validation and certificate extension policy.
