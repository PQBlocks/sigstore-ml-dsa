"""Tests for core ML-DSA key generation.

Contract:
  In:  level in {ML-DSA-44, ML-DSA-65, ML-DSA-87}
  Out: MLDSASigner wrapping private/public keys
"""
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)
from cryptography.hazmat.primitives import serialization as s
from pqblocks_sigstore_ml_dsa import MLDSASigner, MLDSACertificateVerifier

# FIPS 204 Table 2, Section 3 (signature bytes, raw public key bytes)
LEVEL_SIZES = {
    "ML-DSA-44": (2420, 1312),
    "ML-DSA-65": (3309, 1952),
    "ML-DSA-87": (4627, 2592),
}

_HAZMAT_PRIVATE = {
    "ML-DSA-44": MLDSA44PrivateKey,
    "ML-DSA-65": MLDSA65PrivateKey,
    "ML-DSA-87": MLDSA87PrivateKey,
}

_LEVEL_ERROR = r"level must be one of ML-DSA-44, ML-DSA-65, ML-DSA-87"


def test_keygen_levels():
    for level in sorted(LEVEL_SIZES):
        signer = MLDSASigner.generate(level=level)

        assert isinstance(signer, MLDSASigner)
        assert signer.level == level
        assert isinstance(signer.private_key, _HAZMAT_PRIVATE[level])

        # Public key route via MLDSACertificateVerifier wrapper
        verifier = signer.public_key()
        assert isinstance(verifier, MLDSACertificateVerifier)
        assert verifier.public_key is not None

        _, pub_len = LEVEL_SIZES[level]
        pub_raw = verifier.public_key.public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
        assert len(pub_raw) == pub_len


def test_invalid_level_rejected():
    for bad_level in ("ML-DSA-99", "mldsa-65", "ML-DSA-65 "):
        with pytest.raises(ValueError, match=_LEVEL_ERROR):
            MLDSASigner.generate(level=bad_level)


def test_key_pem_roundtrip():
    signer = MLDSASigner.generate(level="ML-DSA-65")

    # 1. Serialize private key as PKCS#8 PEM (per spec serialization section)
    pem_private = signer.private_key.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())

    # 2. Reload via cryptography's standard loader (advanced-caller constructor)
    loaded_private_key = s.load_pem_private_key(pem_private, password=None)
    reloaded = MLDSASigner(private_key=loaded_private_key)

    # 3. Key identity preserved: public key raw bytes match
    orig_pub_raw = signer.public_key().public_key.public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw)
    reload_pub_raw = reloaded.public_key().public_key.public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw)
    assert orig_pub_raw == reload_pub_raw

    # 4. Functional identity preserved: sign with reloaded key, verify via product verifier
    data = b"Roundtrip payload"
    context = b"Roundtrip context"
    signature = loaded_private_key.sign(data, context=context)
    assert signer.public_key().verify(signature, data, context=context) is True