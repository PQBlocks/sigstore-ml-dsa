"""Tests for ML-DSA signing primitive (MLDSASigner.sign)."""
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)
from pqblocks_sigstore_ml_dsa import MLDSASigner, MLDSACertificateVerifier

# FIPS 204 Table 2, Section 3 (signature bytes per level)
LEVEL_SIG_SIZES = {
    "ML-DSA-44": 2420,
    "ML-DSA-65": 3309,
    "ML-DSA-87": 4627,
}

_LARGE_PAYLOAD = b"x" * (16 * 1024 * 1024)  # 16 MiB


def _signer(level: str = "ML-DSA-65") -> MLDSASigner:
    return MLDSASigner.generate(level=level)


def test_sign_returns_bytes_with_expected_size():
    for level, expected_size in LEVEL_SIG_SIZES.items():
        signer = _signer(level)
        signature = signer.sign(b"Hello, world!", context="example")
        assert isinstance(signature, bytes)
        assert len(signature) == expected_size


def test_sign_randomization():
    """Signing the same message twice yields different signatures (ML-DSA is randomized),
    and both verify under the same key (E15)."""
    signer = _signer()
    data = b"deterministic input, randomized signature"
    sig1 = signer.sign(data, context="ctx")
    sig2 = signer.sign(data, context="ctx")
    assert sig1 != sig2
    verifier = signer.public_key()
    assert verifier.verify(sig1, data, context="ctx") is True
    assert verifier.verify(sig2, data, context="ctx") is True


def test_sign_empty_message():
    """Empty message input signs and verifies successfully (E1)."""
    signer = _signer()
    signature = signer.sign(b"", context="ctx")
    assert isinstance(signature, bytes)
    assert len(signature) == LEVEL_SIG_SIZES["ML-DSA-65"]
    assert signer.public_key().verify(signature, b"", context="ctx") is True


def test_sign_empty_context_accepted():
    """Empty context string is accepted by the primitive (E2)."""
    signer = _signer()
    signature = signer.sign(b"some data", context="")
    verifier = signer.public_key()
    assert verifier.verify(signature, b"some data", context="") is True


def test_sign_context_bytes():
    """Non-ASCII context string (<= 255 bytes UTF-8) is accepted and enforced
    between sign and verify (E10, E14)."""
    signer = _signer()
    data = b"unicode context message"
    context = "ünïcödë-คอนเทกซ์"
    signature = signer.sign(data, context=context)
    verifier = signer.public_key()
    assert verifier.verify(signature, data, context=context) is True
    assert verifier.verify(signature, data, context="different-context") is False


def test_sign_large_payload():
    """Large payload (16 MiB) signs and verifies within resource limits (E17)."""
    signer = _signer()
    signature = signer.sign(_LARGE_PAYLOAD, context="large")
    assert isinstance(signature, bytes)
    assert len(signature) == LEVEL_SIG_SIZES["ML-DSA-65"]
    assert signer.public_key().verify(signature, _LARGE_PAYLOAD, context="large") is True


def test_sign_data_must_be_bytes():
    """Type confusion: data passed as str instead of bytes raises TypeError
    naming the expected type (E8)."""
    signer = _signer()
    with pytest.raises(TypeError, match="data must be bytes"):
        signer.sign("not bytes", context="ctx")  # type: ignore[arg-type]


def test_sign_none_data_rejected():
    """None data raises TypeError naming bytes (E9)."""
    signer = _signer()
    with pytest.raises(TypeError, match="data must be bytes"):
        signer.sign(None, context="ctx")  # type: ignore[arg-type]


def test_sign_oversized_context_rejected():
    """Context longer than 255 bytes raises ValueError naming the FIPS 204 limit (E3)."""
    signer = _signer()
    oversized = "x" * 256
    with pytest.raises(ValueError, match="255"):
        signer.sign(b"data", context=oversized)


def test_sign_no_context():
    """Signing with context=None works and verifies with context=None."""
    signer = _signer()
    signature = signer.sign(b"no context here")
    assert signer.public_key().verify(signature, b"no context here") is True
