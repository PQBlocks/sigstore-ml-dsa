# pqblocks-sigstore-ml-dsa

[![Status: Stable](https://img.shields.io/badge/status-Stable-059669.svg)](https://pqblocks.github.io)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python: >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-3776ab.svg)](pyproject.toml)
[![CI](https://github.com/PQBlocks/sigstore-ml-dsa/actions/workflows/ci.yml/badge.svg)](https://github.com/PQBlocks/sigstore-ml-dsa/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pqblocks-sigstore-ml-dsa.svg)](https://pypi.org/project/pqblocks-sigstore-ml-dsa/)
[![Docs](https://img.shields.io/badge/docs-pqblocks.github.io-0f172a.svg)](https://pqblocks.github.io/packages/sigstore-ml-dsa/)

FIPS 204 ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) signing, verification, RFC 9881 X.509 certificate envelopes, DSSE v1 envelope assembly, and Rekor log metadata glue for Sigstore workflows.

> [!NOTE]
> `pqblocks-sigstore-ml-dsa` delegates all FIPS 204 ML-DSA cryptographic primitives to [`cryptography`](https://cryptography.io/) (`cryptography>=50.0.1`) rather than re-implementing lattice arithmetic in Python. This package is conformance-verified against NIST ACVP and Project Wycheproof test vectors; it is not FIPS 140-3 certified.

## Installation

**PyPI:** [https://pypi.org/project/pqblocks-sigstore-ml-dsa/](https://pypi.org/project/pqblocks-sigstore-ml-dsa/) · **Docs:** [https://pqblocks.github.io/packages/sigstore-ml-dsa/](https://pqblocks.github.io/packages/sigstore-ml-dsa/)

```bash
pip install pqblocks-sigstore-ml-dsa
```

Requires Python `>=3.11` and `cryptography>=50.0.1`.

## Quickstart

```python
from pqblocks_sigstore_ml_dsa import (
    MLDSASigner,
    assemble_dsse,
    dsse_pae,
    verify_rekor_inclusion,
)

signer = MLDSASigner.generate(level="ML-DSA-65")
payload = b'{"_type": "https://in-toto.io/Statement/v1", "subject": []}'
payload_type = "application/vnd.in-toto+json"

pae = dsse_pae(payload_type, payload)
signature = signer.sign(pae, context="sigstore-bundle-v1")
envelope = assemble_dsse(signature, payload, payload_type)

verifier = signer.public_key()
assert verifier.verify(signature, pae, context="sigstore-bundle-v1") is True
assert verifier.verify(signature, pae, context="wrong-context") is False

rekor_entry = {
    "uuid": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
    "integratedTime": "2026-12-07T06:00:00Z",
    "logIndex": 1001,
}
assert verify_rekor_inclusion(envelope, rekor_entry) is True
print(f"ML-DSA-65 OK: sig_bytes={len(signature)}")
```

## Architecture

### Component & Data Flow

```mermaid
flowchart TD
    A["Artifact / In-Toto Statement (bytes)"] --> B["DSSE v1 PAE Encoder (dsse_pae)"]
    B --> C["MLDSASigner (ML-DSA-44 / 65 / 87)"]
    C --> D["cryptography hazmat ML-DSA (FIPS 204)"]
    D --> E["DSSE Envelope Builder (assemble_dsse)"]
    C --> F["RFC 9881 X.509 Builder (build_certificate)"]
    E --> G["Rekor Metadata Check (verify_rekor_inclusion)"]
    E --> H["MLDSACertificateVerifier (PEM / DER / Raw / AKP JWK)"]
    H --> D
```

### Signing & Verification Sequence

```mermaid
sequenceDiagram
    participant Producer as "Artifact Producer"
    participant Signer as "MLDSASigner (FIPS 204)"
    participant DSSE as "DSSE / Rekor Glue"
    participant Verifier as "MLDSACertificateVerifier"

    Producer->>DSSE: "dsse_pae(payloadType, payload)"
    DSSE-->>Producer: "PAE bytes"
    Producer->>Signer: "sign(pae, context)"
    Signer-->>Producer: "ML-DSA signature (2420 / 3309 / 4627 B)"
    Producer->>DSSE: "assemble_dsse(signature, payload, payloadType)"
    DSSE-->>Verifier: "DSSE envelope JSON + Rekor entry"
    Verifier->>DSSE: "verify_rekor_inclusion(envelope, rekor_entry)"
    alt "Metadata & PAE signature valid"
        Verifier->>Verifier: "verify(sig, pae, context) -> True"
    else "Tampered, wrong key, or context mismatch"
        Verifier->>Verifier: "verify(...) -> False"
    end
```

## CLI Usage (`pqblocks-sigstore-ml-dsa`)

### Sign an artifact

Produces a DSSE envelope JSON file (`--output`) or prints to stdout:

```bash
pqblocks-sigstore-ml-dsa sign \
  --artifact release.tar.gz \
  --key signing-key-pkcs8.pem \
  --context sigstore-bundle-v1 \
  --level ML-DSA-65 \
  --output release.dsse.json
```

- `--level` is optional; when provided, it asserts that the loaded PKCS#8 PEM key matches `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`.
- `--context` is optional and enforced at `<= 255` UTF-8 bytes per FIPS 204.

### Verify a DSSE envelope

Validates DSSE envelope structure, payload-to-artifact byte equality, optional Rekor log ID presence, and (when `--public-key` is supplied) cryptographic ML-DSA signature verification:

```bash
pqblocks-sigstore-ml-dsa verify \
  --artifact release.tar.gz \
  --signature release.dsse.json \
  --public-key signing-key-spki.pem \
  --context sigstore-bundle-v1 \
  --rekor-log-id 01234567-89ab-cdef-0123-456789abcdef
```

Exit codes:
- `0` — Verification succeeded (JSON detail written to stdout).
- `1` — Verification failed (missing file, malformed JSON/envelope, payload mismatch, invalid signature, or invalid argument; diagnostic written to stderr).

## Public API Summary

| Symbol | Role |
|---|---|
| `MLDSASigner` | Generate keys (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`), sign payloads with optional `<= 255`-byte context, export/import PKCS#8 PEM/DER and `AKP` JWK. |
| `MLDSACertificateVerifier` | Verify ML-DSA signatures (returns `bool`; invalid signatures return `False`), load/export SPKI PEM/DER, raw FIPS 204 keys, and `AKP` JWK. |
| `dsse_pae(payload_type, payload)` | Compute DSSE v1 Pre-Authentication Encoding (`PAE`). |
| `assemble_dsse(signature, payload, payload_type)` | Build `sigstore-models`-compatible DSSE v1 envelope `dict`. |
| `build_certificate(...)` | Build self-signed RFC 9881 X.509 certificate for `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. |
| `verify_rekor_inclusion(envelope, rekor_entry)` | Offline structural validation of DSSE envelope and Rekor entry metadata (`uuid`, `integratedTime`, `logIndex`). |
| `SerializationError`, `DSSEEnvelopeError` | Typed `ValueError` subclasses for malformed keys/envelopes. |

## Verification & Benchmarks

- **Test suite**: 362 pytest items passed (0 failed, 0 skipped), including 45 NIST ACVP `ML-DSA-sigVer-FIPS204` cases, 180 NIST ACVP `ML-DSA-sigGen-FIPS204-tr1` cases, and 631 Project Wycheproof ML-DSA verify vectors (`mldsa_44_verify_test`, `mldsa_65_verify_test`, `mldsa_87_verify_test`). See [TESTING.md](TESTING.md) and [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md).
- **Latency**: ML-DSA-65 verification p99 is `0.117 ms` (0 B payload) and `0.164 ms` (1 KiB payload) on `cryptography==51.0.1` (`14,042 B` wheel). See [BENCHMARKS.md](BENCHMARKS.md).

## Maintainer & License

- **Author / Maintainer**: Govind Dubey (`@MrGovindDubey`, `govinddubeycse+pqblocks@gmail.com`)
- **Organization**: [PQBlocks](https://pqblocks.github.io)
- **License**: [Apache-2.0](LICENSE) (see [NOTICE](NOTICE))
