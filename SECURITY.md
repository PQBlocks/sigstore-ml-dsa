# Security Policy (`pqblocks-sigstore-ml-dsa`)

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via private email rather than opening a public GitHub issue:

- **Security Contact**: Govind Dubey (`govinddubeycse+pqblocks@gmail.com`)
- **GitHub**: `@MrGovindDubey` (`https://github.com/PQBlocks/sigstore-ml-dsa`)

Include:
1. Package version (`pqblocks-sigstore-ml-dsa`) and `cryptography` version.
2. Minimal reproduction script or malformed input vector.
3. Observed vs. expected behavior.

We acknowledge vulnerability reports within 48 hours and coordinate remediation and disclosure before publishing advisories.

## Scope

This package delegates all FIPS 204 ML-DSA cryptographic math to `cryptography.hazmat.primitives.asymmetric.mldsa` (`cryptography>=50.0.1`). Vulnerabilities in the underlying OpenSSL/cryptography backend should also be checked against upstream `pyca/cryptography` advisories. This wrapper is conformance-verified against NIST ACVP and Project Wycheproof vectors; it is not FIPS 140-3 certified.
