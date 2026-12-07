import pytest
from pqblocks_sigstore_ml_dsa import MLDSASigner, MLDSACertificateVerifier

# FIPS 204 Table 2, Section 3 (signature bytes per level)
LEVEL_SIG_SIZES = {
    "ML-DSA-44": 2420,
    "ML-DSA-65": 3309,
    "ML-DSA-87": 4627,
}

# Sample test data
_SAMPLE_DATA = b"Hello, world!"
_SAMPLE_CONTEXT = "example"

def _signer(level: str = "ML-DSA-65") -> MLDSASigner:
    return MLDSASigner.generate(level=level)

def _verifier(signer: MLDSASigner):
    return signer.public_key()

def test_verify_valid():
    """S3: Valid signature over valid data with matching context should verify."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    assert verifier.verify(signature, _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is True

def test_verify_tampered_signature():
    """S3 / E5: One bit flipped mid-signature -> False, no exception leak."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    tampered = bytearray(signature)
    tampered[100] ^= 0x01  # flip one bit in the middle of the signature
    assert verifier.verify(bytes(tampered), _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False


def test_verify_appended_byte_rejected():
    """S3: Signature with an appended byte (wrong length) -> False."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    assert verifier.verify(signature + b"\x00", _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False


def test_verify_empty_signature_rejected():
    """S3 / E6: Zero-byte signature -> False, no IndexError/struct crash."""
    signer = _signer()
    verifier = _verifier(signer)
    assert verifier.verify(b"", _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False


def test_verify_one_byte_signature_rejected():
    """S3 / E6: One-byte signature -> False, no crash."""
    signer = _signer()
    verifier = _verifier(signer)
    assert verifier.verify(b"\x00", _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False


def test_verify_wrong_data_rejected():
    """S3: Valid signature over different data -> False."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    assert verifier.verify(signature, b"other data", context=_SAMPLE_CONTEXT) is False


def test_verify_data_must_be_bytes():
    """S3 / E8: data passed as str -> TypeError naming bytes."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    with pytest.raises(TypeError, match="data must be bytes"):
        verifier.verify(signature, "not bytes", context=_SAMPLE_CONTEXT)  # type: ignore[arg-type]


def test_verify_signature_must_be_bytes():
    """S3: signature passed as str -> TypeError naming bytes."""
    signer = _signer()
    verifier = _verifier(signer)
    with pytest.raises(TypeError, match="signature must be bytes"):
        verifier.verify("not bytes", _SAMPLE_DATA, context=_SAMPLE_CONTEXT)  # type: ignore[arg-type]


def test_verify_oversized_context_rejected():
    """S3 / E3: context > 255 bytes on verify -> ValueError naming the FIPS 204 limit."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    with pytest.raises(ValueError, match="255"):
        verifier.verify(signature, _SAMPLE_DATA, context="x" * 256)


def test_verify_context_wrong_type_rejected():
    """S3: context of unsupported type (int) -> TypeError naming str/bytes/None."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    with pytest.raises(TypeError, match="context must be a str, bytes, or None"):
        verifier.verify(signature, _SAMPLE_DATA, context=123)  # type: ignore[arg-type]


def test_verify_context_bytes_accepted():
    """S3: context passed as bytes verifies identically to the str form."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    assert verifier.verify(signature, _SAMPLE_DATA, context=_SAMPLE_CONTEXT.encode()) is True

def test_verify_truncated_signature():
    """S3: Truncated signature should reject and return False (no IndexError)."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    truncated = signature[:-10]  # Remove last 10 bytes
    assert verifier.verify(truncated, _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False

def test_verify_cross_parameter_rejection():
    """S3: Signature from different parameter set should reject."""
    signer1 = _signer("ML-DSA-44")
    signer2 = _signer("ML-DSA-65")
    signature = signer1.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer2)
    assert verifier.verify(signature, _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False

def test_verify_wrong_key():
    """S3: Signature valid for one key should reject for different verification key."""
    signer1 = _signer("ML-DSA-65")
    signer2 = _signer("ML-DSA-65")
    # Sign with one private key
    signature = signer1.sign(_SAMPLE_DATA, context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer2)  # Different public key
    assert verifier.verify(signature, _SAMPLE_DATA, context=_SAMPLE_CONTEXT) is False

def test_verify_context_mismatch():
    """S3: Context mismatch should reject."""
    signer = _signer()
    signature = signer.sign(_SAMPLE_DATA, context="first")
    verifier = _verifier(signer)
    assert verifier.verify(signature, _SAMPLE_DATA, context="second") is False

def test_verify_empty_message():
    """S3: Empty message should sign and verify successfully."""
    signer = _signer()
    signature = signer.sign(b"", context=_SAMPLE_CONTEXT)
    verifier = _verifier(signer)
    assert verifier.verify(signature, b"", context=_SAMPLE_CONTEXT) is True

def test_verify_empty_context():
    """S3: Empty context string should be accepted."""
    signer = _signer()
    data = _SAMPLE_DATA
    signature = signer.sign(data, context="")
    verifier = _verifier(signer)
    assert verifier.verify(signature, data, context="") is True