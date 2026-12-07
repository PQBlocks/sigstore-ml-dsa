# Use Cases (`pqblocks-sigstore-ml-dsa`)

## 1. Post-Quantum CI/CD Artifact Signing & Verification

Sign build artifacts or in-toto/SLSA provenance statements using FIPS 204 ML-DSA-65 (or ML-DSA-44 / ML-DSA-87) with explicit domain-separation `context` strings (`<= 255` bytes) and wrap them in standard `sigstore-models`-compatible DSSE v1 envelopes.

## 2. DSSE v1 Pre-Authentication Encoding (PAE) & Rekor Entry Glue

Compute DSSE v1 PAE bytes (`dsse_pae`), sign over PAE with `MLDSASigner`, assemble Rekor-ready DSSE envelopes (`assemble_dsse`), and validate Rekor transparency log entry metadata (`verify_rekor_inclusion`) in offline verification pipelines.

## 3. RFC 9881 X.509 Certificate Envelope Construction

Build self-signed RFC 9881 X.509 certificates carrying `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`), `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`), or `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`) SPKI and signature algorithms for Fulcio-style ephemeral or root-signing testbeds.

## 4. Key Interchange Across PEM, DER, Raw FIPS 204, and AKP JWK

Convert ML-DSA keys cleanly across:
- SPKI PEM / DER (`public_key_pem`, `public_key_der`, `from_public_key_pem`, `from_public_key_der`)
- PKCS#8 PEM / DER (`private_key_pem`, `private_key_der`, `from_private_key_pem`, `from_private_key_der`)
- Raw FIPS 204 public keys (`raw_public_key`, `from_raw_public_key`)
- JOSE Asymmetric Key Pair (`kty: "AKP"`) JWK dictionaries (`public_key_to_jwk`, `private_key_to_jwk`, `from_public_key_jwk`, `from_private_key_jwk`)

## 5. Offline Conformance & Latency Regression Gates

Verify ML-DSA implementations against NIST ACVP FIPS 204 and Project Wycheproof vector suites with sub-millisecond (`< 0.4 ms` p99 at ML-DSA-65) verification overhead in CI/CD security gates.
