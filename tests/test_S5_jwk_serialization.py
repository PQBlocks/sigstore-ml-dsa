"""Tests for JWK serialization and loading (AKP key type)."""

import pytest
import json
from pqblocks_sigstore_ml_dsa import (
    MLDSASigner,
    MLDSACertificateVerifier,
    SerializationError,
)


def generate_signer():
    """Helper: generate an ML-DSA-65 signer for testing."""
    return MLDSASigner.generate("ML-DSA-65")


class TestJWKRoundtrip:
    """test_jwk_roundtrip: signer -> JWK dict -> load -> functional key."""

    def test_public_jwk_roundtrip(self):
        signer = generate_signer()
        verifier = signer.public_key()
        jwk = verifier.public_key_to_jwk()
        loaded = MLDSACertificateVerifier.from_public_key_jwk(jwk)
        message = b"roundtrip message"
        sig = signer.sign(message)
        assert loaded.verify(sig, message), "JWK roundtrip verifier must accept original signature"

    def test_private_jwk_roundtrip(self):
        signer = generate_signer()
        jwk = signer.private_key_to_jwk()
        loaded = MLDSASigner.from_private_key_jwk(jwk)
        message = b"private jwk roundtrip message"
        sig = loaded.sign(message)
        assert signer.public_key().verify(sig, message), "JWK roundtrip signer must produce valid signatures"


class TestJWKInterop:
    """test_jwk_interop: JWK structure conforms to RFC 7517/7518 conventions."""

    def test_public_jwk_fields(self):
        signer = generate_signer()
        jwk = signer.public_key().public_key_to_jwk()
        assert jwk["kty"] == "AKP", "ML-DSA public JWK must use kty=AKP (RFC 7517 generic + draft IETF)"
        assert jwk["alg"] == "ML-DSA-65"
        assert isinstance(jwk["pub"], str) and len(jwk["pub"]) > 0

    def test_public_jwk_json_roundtrip(self):
        signer = generate_signer()
        jwk = signer.public_key().public_key_to_jwk()
        json_text = json.dumps(jwk)
        parsed = json.loads(json_text)
        loaded = MLDSACertificateVerifier.from_public_key_jwk(parsed)
        message = b"json roundtrip"
        sig = signer.sign(message)
        assert loaded.verify(sig, message)


class TestJWKMissingFieldsRejected:
    """test_jwk_missing_fields_rejected: malformed JWKs must raise SerializationError."""

    def test_missing_kty_rejected(self):
        malformed = {"alg": "ML-DSA-65", "pub": "AAAA"}
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_jwk(malformed)

    def test_missing_pub_rejected(self):
        malformed = {"kty": "AKP", "alg": "ML-DSA-65"}
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_jwk(malformed)

    def test_wrong_kty_rejected(self):
        malformed = {"kty": "EC", "alg": "ML-DSA-65", "pub": "AAAA"}
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_jwk(malformed)

    def test_wrong_alg_rejected(self):
        signer = generate_signer()
        jwk = signer.public_key().public_key_to_jwk()
        jwk["alg"] = "ES256"
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_jwk(jwk)

    def test_missing_private_fields_rejected(self):
        malformed = {"kty": "AKP", "alg": "ML-DSA-65"}
        with pytest.raises(SerializationError):
            MLDSASigner.from_private_key_jwk(malformed)
