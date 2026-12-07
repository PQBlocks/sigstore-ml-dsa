"""RFC 9881 X.509 certificate envelope builder.

Builds X.509 certificates carrying ML-DSA public keys (id-ml-dsa-44 / 65 / 87
OIDs per RFC 9881). Wraps ``cryptography.x509``; does not re-implement
certificate math.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Final, List

from cryptography import x509

from .core import (
    MLDSACertificateVerifier,
    SerializationError,
    _LEVELS,
    _level_for_private_key,
    _level_for_public_key,
)

# RFC 9881 / FIPS 204 AlgorithmIdentifier DER encodings (OID only, parameters absent)
_ALG_ID_DER: Final[dict[str, bytes]] = {
    "ML-DSA-44": bytes.fromhex("300b0609608648016503040311"),  # 2.16.840.1.101.3.4.3.17
    "ML-DSA-65": bytes.fromhex("300b0609608648016503040312"),  # 2.16.840.1.101.3.4.3.18
    "ML-DSA-87": bytes.fromhex("300b0609608648016503040313"),  # 2.16.840.1.101.3.4.3.19
}

ML_DSA_44_OID = "2.16.840.1.101.3.4.3.17"
ML_DSA_65_OID = "2.16.840.1.101.3.4.3.18"
ML_DSA_87_OID = "2.16.840.1.101.3.4.3.19"


def _der_length(length: int) -> bytes:
    """Encode a non-negative integer as a definite-form DER length octets."""
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _encode_bit_string(sig_bytes: bytes) -> bytes:
    """Encode signature bytes as a DER BIT STRING (0 unused bits)."""
    payload = b"\x00" + sig_bytes
    return b"\x03" + _der_length(len(payload)) + payload


def build_certificate(
    *,
    public_key: MLDSACertificateVerifier,
    subject_dn: x509.Name,
    extensions: List[x509.ExtensionType],
    private_key,
    level: str = "ML-DSA-65",
    validity_days: int = 365,
) -> x509.Certificate:
    """Build an RFC 9881 self-signed X.509 certificate envelope for ML-DSA.

    Args:
        public_key: MLDSACertificateVerifier wrapping the ML-DSA public key.
        subject_dn: Subject (and issuer) Distinguished Name (``x509.Name``).
        extensions: List of X.509 extensions (e.g., ``BasicConstraints``, ``KeyUsage``).
        private_key: ML-DSA private key (``cryptography`` hazmat) for signing.
        level: ML-DSA parameter set (``"ML-DSA-44"``, ``"ML-DSA-65"``, or ``"ML-DSA-87"``).
        validity_days: Certificate validity window in days (default: 365).

    Returns:
        A ``cryptography.x509.Certificate`` object.

    Raises:
        SerializationError: If inputs are malformed or signing/assembly fails.
    """
    if level not in _LEVELS:
        raise SerializationError(
            f"Unsupported ML-DSA level {level!r}; expected one of {', '.join(sorted(_LEVELS))}"
        )
    if not isinstance(public_key, MLDSACertificateVerifier):
        raise SerializationError("public_key must be an MLDSACertificateVerifier")
    if not isinstance(subject_dn, x509.Name):
        raise SerializationError("subject_dn must be a cryptography.x509.Name")
    if validity_days <= 0:
        raise SerializationError("validity_days must be positive")

    pk = public_key.public_key
    pk_level = _level_for_public_key(pk)
    if pk_level != level:
        raise SerializationError(
            f"Public key level {pk_level} does not match requested level {level}"
        )

    try:
        sk_level = _level_for_private_key(private_key)
    except TypeError as e:
        raise SerializationError(str(e)) from e
    if sk_level != level:
        raise SerializationError(
            f"Private key level {sk_level} does not match requested level {level}"
        )

    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject_dn)
        .issuer_name(subject_dn)
        .public_key(pk)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=validity_days))
    )

    for ext in extensions:
        builder = builder.add_extension(ext, critical=False)

    cert_unsigned = builder.create_unsigned()
    tbs_der = cert_unsigned.tbs_certificate_bytes

    try:
        signature = private_key.sign(tbs_der, None)
    except Exception as e:
        raise SerializationError(f"ML-DSA signing failed: {e}") from e

    alg_id_der = _ALG_ID_DER[level]
    bit_string = _encode_bit_string(signature)
    body = tbs_der + alg_id_der + bit_string
    cert_der = b"\x30" + _der_length(len(body)) + body

    try:
        return x509.load_der_x509_certificate(cert_der)
    except Exception as e:
        raise SerializationError(f"Failed to parse constructed certificate DER: {e}") from e
