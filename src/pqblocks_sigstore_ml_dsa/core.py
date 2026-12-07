"""Core ML-DSA key generation, signing, verification, DSSE, and serialization.

Wraps ``cryptography``'s FIPS 204 ML-DSA hazmat primitives:
``cryptography.hazmat.primitives.asymmetric.mldsa`` (``cryptography >= 50.0.1``).

This module does NOT re-implement ML-DSA mathematics. It owns parameter-set
validation, keypair generation, PEM/DER/JWK/raw serialization, DSSE v1 PAE and
envelope assembly, and typed verification wrappers.

ML-DSA parameter sizes per FIPS 204 Table 2 (Section 3):
  level        signature  raw public key  raw private key (expanded)
  ML-DSA-44    2420       1312            2560
  ML-DSA-65    3309       1952            4032
  ML-DSA-87    4627       2592            4896
"""

from __future__ import annotations

import base64
import binascii
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as c_serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

# level -> (private key class, public key class, sig bytes, pub raw bytes, priv raw bytes)
_LEVELS: Final[dict[str, tuple]] = {
    "ML-DSA-44": (MLDSA44PrivateKey, MLDSA44PublicKey, 2420, 1312, 2560),
    "ML-DSA-65": (MLDSA65PrivateKey, MLDSA65PublicKey, 3309, 1952, 4032),
    "ML-DSA-87": (MLDSA87PrivateKey, MLDSA87PublicKey, 4627, 2592, 4896),
}

_VALID_LEVELS: Final = tuple(sorted(_LEVELS))
_LEVEL_ERROR: Final = (
    "level must be one of ML-DSA-44, ML-DSA-65, ML-DSA-87"
)

# FIPS 204 context limit (bytes), RFC 9881 §3 / FIPS 204 §3.3
_MAX_CONTEXT_BYTES: Final = 255

# Expected raw key sizes per level (FIPS 204 Table 2)
_RAW_PUB_SIZES: Final = {
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
}
_RAW_PRIV_SIZES: Final = {
    "ML-DSA-44": 2560,
    "ML-DSA-65": 4032,
    "ML-DSA-87": 4896,
}


class SerializationError(ValueError):
    """Raised when PEM/DER/JWK/raw key parsing fails (malformed, wrong type, truncated)."""


class DSSEEnvelopeError(ValueError):
    """Raised when DSSE envelope assembly fails (bad types, empty fields)."""


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1 Pre-Authentication Encoding (PAE).

    PAE(type, body) = "DSSEv1" + SP + len(type) + SP + type + SP + len(body) + SP + body
    """
    if not isinstance(payload_type, str) or not payload_type:
        raise DSSEEnvelopeError("payload_type must be a non-empty str")
    if not isinstance(payload, (bytes, bytearray)):
        raise DSSEEnvelopeError("payload must be bytes")
    type_bytes = payload_type.encode("utf-8")
    body = bytes(payload)
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(body)).encode("ascii")
        + b" "
        + body
    )


def assemble_dsse(
    signature: bytes,
    payload: bytes,
    payload_type: str,
) -> dict:
    """Assemble a DSSE v1 envelope dict ready for Rekor submission.

    The DSSE envelope wire format (secure-systems-lab/dsse v1.0.0) is a JSON
    object with ``payloadType``, base64 ``payload``, and a ``signatures``
    array whose entries carry a base64 ``sig`` and an optional ``keyid``.

    This function performs no signing: the caller supplies the signature over
    the DSSE PAE encoding of ``payload``/``payload_type`` (see :func:`dsse_pae`).

    Args:
        signature: Raw signature bytes over the PAE encoding.
        payload: Raw payload bytes (e.g. an in-toto statement).
        payload_type: DSSE payload type, e.g. ``"application/vnd.in-toto+json"``.

    Returns:
        A JSON-serializable dict with keys ``payload``, ``payloadType`` and
        ``signatures``.

    Raises:
        DSSEEnvelopeError: On wrong argument types or empty signature /
            payload type.
    """
    if not isinstance(signature, (bytes, bytearray)):
        raise DSSEEnvelopeError("signature must be bytes")
    if not isinstance(payload, (bytes, bytearray)):
        raise DSSEEnvelopeError("payload must be bytes")
    if not isinstance(payload_type, str):
        raise DSSEEnvelopeError("payload_type must be str")
    if not signature:
        raise DSSEEnvelopeError("signature must be non-empty")
    if not payload_type:
        raise DSSEEnvelopeError("payload_type must be non-empty")

    return {
        "payload": base64.b64encode(bytes(payload)).decode("ascii"),
        "payloadType": payload_type,
        "signatures": [
            {
                "sig": base64.b64encode(bytes(signature)).decode("ascii"),
            }
        ],
    }


def _level_for_private_key(private_key) -> str:
    if isinstance(private_key, MLDSA44PrivateKey):
        return "ML-DSA-44"
    if isinstance(private_key, MLDSA65PrivateKey):
        return "ML-DSA-65"
    if isinstance(private_key, MLDSA87PrivateKey):
        return "ML-DSA-87"
    raise TypeError("private_key must be an ML-DSA private key from cryptography hazmat")


def _level_for_public_key(public_key) -> str:
    if isinstance(public_key, MLDSA44PublicKey):
        return "ML-DSA-44"
    if isinstance(public_key, MLDSA65PublicKey):
        return "ML-DSA-65"
    if isinstance(public_key, MLDSA87PublicKey):
        return "ML-DSA-87"
    raise TypeError("public_key must be an ML-DSA public key from cryptography hazmat")


def _normalize_context(context) -> bytes | None:
    """Encode an optional FIPS 204 context string to its UTF-8 bytes form."""
    if context is None:
        return None
    if isinstance(context, str):
        return context.encode("utf-8")
    if isinstance(context, (bytes, bytearray)):
        return bytes(context)
    raise TypeError("context must be a str, bytes, or None")


def _decode_base64url(value: str, field_name: str) -> bytes:
    """Strictly decode an unpadded or padded base64url string."""
    if not isinstance(value, str) or not value:
        raise SerializationError(f"JWK field {field_name!r} must be a non-empty string")
    if "+" in value or "/" in value:
        raise SerializationError(f"JWK {field_name} is not valid base64url")
    padding = "=" * (-len(value) % 4)
    std = (value + padding).replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(std, validate=True)
    except (binascii.Error, ValueError, TypeError) as e:
        raise SerializationError(f"JWK {field_name} is not valid base64url: {e}") from e


def _validate_jwk_alg_and_crv(jwk: dict, actual_level: str) -> None:
    """Validate optional JWK 'alg' and 'crv' fields against an ML-DSA key level."""
    crv = jwk.get("crv")
    if crv is not None:
        if crv not in _LEVELS:
            raise SerializationError(
                f"JWK crv must be one of {_VALID_LEVELS}; got {crv!r}"
            )
        if crv != actual_level:
            raise SerializationError(
                f"JWK crv {crv!r} does not match key parameter set {actual_level!r}"
            )

    if "alg" in jwk and jwk["alg"] is not None:
        alg = jwk["alg"]
        if not isinstance(alg, str) or (alg != "ML-DSA" and alg not in _LEVELS):
            raise SerializationError(f"JWK alg {alg!r} is not a valid ML-DSA algorithm")
        if alg in _LEVELS and alg != actual_level:
            raise SerializationError(
                f"JWK alg {alg!r} does not match key parameter set {actual_level!r}"
            )


def _load_private_key_pem(pem: bytes):
    """Load ML-DSA private key from PKCS#8 PEM, raising SerializationError on failure."""
    if not isinstance(pem, (bytes, bytearray)):
        raise SerializationError("PEM private key must be bytes")
    try:
        return c_serialization.load_pem_private_key(bytes(pem), password=None)
    except (ValueError, TypeError) as e:
        raise SerializationError(f"Failed to parse PKCS#8 PEM private key: {e}") from e


def _load_private_key_der(der: bytes):
    """Load ML-DSA private key from PKCS#8 DER, raising SerializationError on failure."""
    if not isinstance(der, (bytes, bytearray)):
        raise SerializationError("DER private key must be bytes")
    try:
        return c_serialization.load_der_private_key(bytes(der), password=None)
    except (ValueError, TypeError) as e:
        raise SerializationError(f"Failed to parse PKCS#8 DER private key: {e}") from e


def _load_public_key_pem(pem: bytes):
    """Load ML-DSA public key from SPKI PEM, raising SerializationError on failure."""
    if not isinstance(pem, (bytes, bytearray)):
        raise SerializationError("PEM public key must be bytes")
    pem_bytes = bytes(pem)
    # Detect private-key PEMs up front so the error is a clear type mismatch
    try:
        pem_text = pem_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        pem_text = ""
    if "BEGIN PRIVATE KEY" in pem_text or "BEGIN ENCRYPTED PRIVATE KEY" in pem_text:
        raise SerializationError(
            "PEM contains a private key; expected a public key: type mismatch"
        )
    try:
        return c_serialization.load_pem_public_key(pem_bytes)
    except (ValueError, TypeError) as e:
        raise SerializationError(f"Failed to parse SPKI PEM public key: {e}") from e


def _load_public_key_der(der: bytes):
    """Load ML-DSA public key from SPKI DER, raising SerializationError on failure."""
    if not isinstance(der, (bytes, bytearray)):
        raise SerializationError("DER public key must be bytes")
    try:
        return c_serialization.load_der_public_key(bytes(der))
    except (ValueError, TypeError) as e:
        raise SerializationError(f"Failed to parse SPKI DER public key: {e}") from e


def _load_public_key_raw(raw: bytes):
    """Load ML-DSA public key from raw FIPS 204 bytes, raising SerializationError on failure."""
    if not isinstance(raw, (bytes, bytearray)):
        raise SerializationError("Raw public key must be bytes")
    raw_bytes = bytes(raw)
    for _level, (_priv_cls, pub_cls, _, pub_size, _) in _LEVELS.items():
        if len(raw_bytes) == pub_size:
            try:
                return pub_cls.from_public_bytes(raw_bytes)
            except (ValueError, TypeError) as e:
                raise SerializationError(f"Invalid raw ML-DSA public key: {e}") from e
    raise SerializationError(
        f"Raw public key length {len(raw_bytes)} does not match any ML-DSA parameter set "
        f"(expected: {sorted(_RAW_PUB_SIZES.values())})"
    )


class MLDSASigner:
    """Wrap an ML-DSA private key (and its matching public key)."""

    def __init__(self, private_key) -> None:
        self._level = _level_for_private_key(private_key)
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @classmethod
    def generate(cls, level: str = "ML-DSA-65") -> "MLDSASigner":
        """Generate an ML-DSA keypair at the requested security level."""
        if level not in _LEVELS:
            raise ValueError(
                f"{_LEVEL_ERROR}; got {level!r} (valid: {', '.join(_VALID_LEVELS)})"
            )
        private_key_class = _LEVELS[level][0]
        return cls(private_key_class.generate())

    @property
    def level(self) -> str:
        return self._level

    @property
    def private_key(self):
        """Raw ``cryptography`` hazmat ML-DSA private key object."""
        return self._private_key

    def public_key(self) -> "MLDSACertificateVerifier":
        """Return a verifier bound to this keypair's public key."""
        return MLDSACertificateVerifier(self._public_key)

    # --- Serialization methods ---

    def public_key_der(self) -> bytes:
        """Return public key as SPKI DER bytes."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.DER,
            format=c_serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key_pem(self) -> bytes:
        """Return public key as SPKI PEM bytes."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.PEM,
            format=c_serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def private_key_der(self) -> bytes:
        """Return private key as PKCS#8 DER bytes (unencrypted)."""
        return self._private_key.private_bytes(
            encoding=c_serialization.Encoding.DER,
            format=c_serialization.PrivateFormat.PKCS8,
            encryption_algorithm=c_serialization.NoEncryption(),
        )

    def private_key_pem(self) -> bytes:
        """Return private key as PKCS#8 PEM bytes (unencrypted)."""
        return self._private_key.private_bytes(
            encoding=c_serialization.Encoding.PEM,
            format=c_serialization.PrivateFormat.PKCS8,
            encryption_algorithm=c_serialization.NoEncryption(),
        )

    def raw_public_key(self) -> bytes:
        """Return raw public key bytes (FIPS 204 format, no ASN.1)."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.Raw,
            format=c_serialization.PublicFormat.Raw,
        )

    @classmethod
    def from_private_key_pem(cls, pem: bytes) -> "MLDSASigner":
        """Load signer from PKCS#8 PEM private key."""
        private_key = _load_private_key_pem(pem)
        if not isinstance(private_key, (MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey)):
            raise SerializationError("PEM does not contain an ML-DSA private key")
        return cls(private_key)

    @classmethod
    def from_private_key_der(cls, der: bytes) -> "MLDSASigner":
        """Load signer from PKCS#8 DER private key."""
        private_key = _load_private_key_der(der)
        if not isinstance(private_key, (MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey)):
            raise SerializationError("DER does not contain an ML-DSA private key")
        return cls(private_key)

    # --- JWK serialization methods ---

    def private_key_to_jwk(self) -> dict:
        """Return ML-DSA private key as a JWK dict with private key material (AKP kty)."""
        raw_pub = self.raw_public_key()
        encoded_pub = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii")
        der = self.private_key_der()
        encoded_priv = base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii")
        return {
            "kty": "AKP",
            "crv": self._level,
            "x": encoded_pub,
            "d": encoded_priv,
        }

    @classmethod
    def from_private_key_jwk(cls, jwk: dict) -> "MLDSASigner":
        """Load signer from an ML-DSA private key JWK dict; raise SerializationError on malformed input."""
        if not isinstance(jwk, dict):
            raise SerializationError("JWK must be a dict")
        kty = jwk.get("kty")
        if kty is None:
            raise SerializationError("JWK missing required field 'kty'")
        if kty != "AKP":
            raise SerializationError(
                f"JWK kty must be 'AKP' for ML-DSA keys; got {kty!r}"
            )
        d = jwk.get("d")
        if not isinstance(d, str) or not d:
            raise SerializationError(
                "JWK missing required field 'd' (base64url-encoded private key DER)"
            )
        der = _decode_base64url(d, "d")
        signer = cls.from_private_key_der(der)
        _validate_jwk_alg_and_crv(jwk, signer.level)
        if "x" in jwk and jwk["x"] is not None:
            expected_pub = _decode_base64url(jwk["x"], "x")
            if expected_pub != signer.raw_public_key():
                raise SerializationError("JWK 'x' public key does not match private key 'd'")
        return signer

    def sign(self, message: bytes, context: str | bytes | None = None) -> bytes:
        """Sign ``message`` with the ML-DSA private key.

        Args:
            message: Message bytes to sign; must be ``bytes`` or ``bytearray``.
            context: Optional domain separation string or bytes. When provided,
                must be ``<= 255`` bytes (UTF-8 encoded if ``str``).

        Returns:
            Signature bytes with size derived from the ML-DSA level
            (2420 / 3309 / 4627 bytes for ML-DSA-44 / 65 / 87 respectively).

        Raises:
            TypeError: ``message`` is not ``bytes`` or ``context`` is not
                ``str | bytes | None``.
            ValueError: ``context`` exceeds 255 bytes (FIPS 204 limit).
        """
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        context_bytes = _normalize_context(context)
        if context_bytes is not None and len(context_bytes) > _MAX_CONTEXT_BYTES:
            raise ValueError(
                f"context must be at most {_MAX_CONTEXT_BYTES} bytes (FIPS 204 limit); "
                f"got {len(context_bytes)} bytes"
            )
        return self._private_key.sign(bytes(message), context=context_bytes)

    @classmethod
    def assemble_dsse(cls, signer: "MLDSASigner", payload: bytes, payload_type: str, pae: bytes) -> dict:
        """Assemble a DSSE envelope from a signed PAE.

        Args:
            signer: MLDSASigner instance holding the private key.
            payload: The payload bytes (e.g., in-toto statement).
            payload_type: The DSSE payload type (e.g., ``"application/vnd.in-toto+json"``).
            pae: The PAE encoding of the payload to sign.

        Returns:
            A dict representing the DSSE envelope with base64-encoded payload and signature.
        """
        if not isinstance(signer, cls):
            raise DSSEEnvelopeError("signer must be an MLDSASigner")
        if not isinstance(payload, (bytes, bytearray)):
            raise DSSEEnvelopeError("payload must be bytes")
        if not isinstance(payload_type, str) or not payload_type:
            raise DSSEEnvelopeError("payload_type must be a non-empty str")
        if not isinstance(pae, (bytes, bytearray)):
            raise DSSEEnvelopeError("pae must be bytes")

        signature = signer.sign(bytes(pae))
        encoded_payload = base64.b64encode(bytes(payload)).decode("ascii")
        encoded_signature = base64.b64encode(signature).decode("ascii")

        return {
            "payload": encoded_payload,
            "payloadType": payload_type,
            "signatures": [
                {
                    "sig": encoded_signature,
                    "keyid": None,
                }
            ],
        }


class MLDSACertificateVerifier:
    """Wrap an ML-DSA public key and verify signatures over it."""

    def __init__(self, public_key) -> None:
        self._level = _level_for_public_key(public_key)
        self._public_key = public_key

    @property
    def level(self) -> str:
        return self._level

    @property
    def public_key(self):
        """Raw ``cryptography`` hazmat ML-DSA public key object."""
        return self._public_key

    # --- Serialization methods ---

    def public_key_der(self) -> bytes:
        """Return public key as SPKI DER bytes."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.DER,
            format=c_serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key_pem(self) -> bytes:
        """Return public key as SPKI PEM bytes."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.PEM,
            format=c_serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def raw_public_key(self) -> bytes:
        """Return raw public key bytes (FIPS 204 format, no ASN.1)."""
        return self._public_key.public_bytes(
            encoding=c_serialization.Encoding.Raw,
            format=c_serialization.PublicFormat.Raw,
        )

    @classmethod
    def from_public_key_pem(cls, pem: bytes) -> "MLDSACertificateVerifier":
        """Load verifier from SPKI PEM public key."""
        public_key = _load_public_key_pem(pem)
        if not isinstance(public_key, (MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey)):
            raise SerializationError("PEM does not contain an ML-DSA public key")
        return cls(public_key)

    @classmethod
    def from_public_key_der(cls, der: bytes) -> "MLDSACertificateVerifier":
        """Load verifier from SPKI DER public key."""
        public_key = _load_public_key_der(der)
        if not isinstance(public_key, (MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey)):
            raise SerializationError("DER does not contain an ML-DSA public key")
        return cls(public_key)

    @classmethod
    def from_raw_public_key(cls, raw: bytes) -> "MLDSACertificateVerifier":
        """Load verifier from raw FIPS 204 public key bytes."""
        public_key = _load_public_key_raw(raw)
        return cls(public_key)

    # --- JWK serialization methods ---

    def public_key_to_jwk(self) -> dict:
        """Return ML-DSA public key as a JWK dict (AKP kty, RFC 7517 field names)."""
        raw = self.raw_public_key()
        encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return {
            "kty": "AKP",
            "alg": self._level,
            "crv": self._level,
            "x": encoded,
            "pub": encoded,
        }

    @classmethod
    def from_public_key_jwk(cls, jwk: dict) -> "MLDSACertificateVerifier":
        """Load verifier from an ML-DSA public key JWK dict; raise SerializationError on malformed input."""
        if not isinstance(jwk, dict):
            raise SerializationError("JWK must be a dict")
        kty = jwk.get("kty")
        if kty is None:
            raise SerializationError("JWK missing required field 'kty'")
        if kty != "AKP":
            raise SerializationError(
                f"JWK kty must be 'AKP' for ML-DSA keys; got {kty!r}"
            )
        x = jwk.get("x")
        pub = jwk.get("pub")
        if x is not None and pub is not None and x != pub:
            raise SerializationError("JWK 'x' and 'pub' fields must match when both are present")
        key_b64 = x if x is not None else pub
        if not isinstance(key_b64, str) or not key_b64:
            raise SerializationError(
                "JWK missing required field 'x' or 'pub' (base64url-encoded public key)"
            )
        raw = _decode_base64url(key_b64, "x" if x is not None else "pub")
        verifier = cls.from_raw_public_key(raw)
        _validate_jwk_alg_and_crv(jwk, verifier.level)
        return verifier

    def verify(
        self,
        signature: bytes,
        data: bytes,
        context: str | bytes | None = None,
    ) -> bool:
        """Return True iff ``signature`` is valid over ``data`` (optional context).

        Invalid signatures return False instead of leaking hazmat exceptions.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        if not isinstance(signature, (bytes, bytearray)):
            raise TypeError("signature must be bytes")
        context_bytes = _normalize_context(context)
        if context_bytes is not None and len(context_bytes) > _MAX_CONTEXT_BYTES:
            raise ValueError(
                f"context must be at most {_MAX_CONTEXT_BYTES} bytes (FIPS 204 limit); "
                f"got {len(context_bytes)} bytes"
            )
        try:
            self._public_key.verify(bytes(signature), bytes(data), context=context_bytes)
            return True
        except InvalidSignature:
            return False
