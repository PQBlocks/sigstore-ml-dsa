"""ACVP conformance tests for ML-DSA signature verification and generation per NIST FIPS 204.

Scope: pure ML-DSA (FIPS 204 external interface, hashAlg='none') and FIPS 204
seed-backed private keys (``cryptography`` hazmat ``from_seed_bytes``).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)

from pqblocks_sigstore_ml_dsa import MLDSACertificateVerifier, MLDSASigner
from pqblocks_sigstore_ml_dsa.core import SerializationError

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from vector_fixtures import load_acvp_groups


def _level_from_parameter_set(ps: str):
    return {
        "ML-DSA-44": MLDSA44PrivateKey,
        "ML-DSA-65": MLDSA65PrivateKey,
        "ML-DSA-87": MLDSA87PrivateKey,
    }[ps]


def _get_sigver_test_cases() -> list:
    """Load pure ML-DSA external ACVP sigVer test cases for pytest parametrization."""
    try:
        groups = load_acvp_groups("ML-DSA-sigVer-FIPS204")
    except FileNotFoundError as exc:
        return [
            pytest.param(
                0,
                "",
                "",
                "",
                False,
                None,
                marks=pytest.mark.skip(reason=f"External ACVP vectors unavailable: {exc}"),
            )
        ]
    cases = []
    for group_idx, group in enumerate(groups):
        if group.get("signatureInterface") != "external":
            continue
        if group.get("preHash", "pure") != "pure":
            continue
        for test in group.get("tests", []):
            tc_id = test.get("tcId", f"group{group_idx}_unknown")
            pk_hex = test.get("pk")
            hash_alg = test.get("hashAlg", "none")
            if not pk_hex or hash_alg != "none":
                continue
            cases.append((
                tc_id,
                pk_hex,
                test.get("message", ""),
                test.get("signature", ""),
                test.get("testPassed", False),
                test.get("context"),
            ))
    return cases


def _get_siggen_test_cases() -> list:
    """Load pure ML-DSA external seed-key ACVP sigGen test cases."""
    try:
        groups = load_acvp_groups("ML-DSA-sigGen-FIPS204-tr1")
    except FileNotFoundError as exc:
        return [
            pytest.param(
                0,
                MLDSA44PrivateKey,
                "",
                "",
                None,
                "",
                marks=pytest.mark.skip(reason=f"External ACVP vectors unavailable: {exc}"),
            )
        ]
    cases = []
    for group_idx, group in enumerate(groups):
        if group.get("signatureInterface") != "external":
            continue
        if group.get("preHash", "pure") != "pure":
            continue
        parameter_set = group.get("parameterSet", "ML-DSA-44")
        key_cls = _level_from_parameter_set(parameter_set)
        for test in group.get("tests", []):
            seed_hex = test.get("seed")
            if not seed_hex:
                continue
            tc_id = test.get("tcId", f"group{group_idx}_unknown")
            cases.append((
                tc_id,
                key_cls,
                seed_hex,
                test.get("message", ""),
                test.get("context"),
                test.get("pk", ""),
            ))
    return cases


@pytest.mark.parametrize(
    "tc_id,pk_hex,msg_hex,sig_hex,expected,ctx_hex",
    _get_sigver_test_cases(),
)
def test_ml_dsa_sigver(
    tc_id: int,
    pk_hex: str,
    msg_hex: str,
    sig_hex: str,
    expected: bool,
    ctx_hex: str | None,
) -> None:
    """Test ML-DSA pure signature verification per NIST FIPS 204 ACVP vectors."""
    pk_bytes = bytes.fromhex(pk_hex)
    verifier = MLDSACertificateVerifier.from_raw_public_key(pk_bytes)
    msg_bytes = bytes.fromhex(msg_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    ctx_bytes = bytes.fromhex(ctx_hex) if ctx_hex else None

    result = verifier.verify(sig_bytes, msg_bytes, context=ctx_bytes)
    assert result == expected, f"Test {tc_id}: expected {expected}, got {result}"


@pytest.mark.parametrize(
    "tc_id,key_cls,seed_hex,msg_hex,ctx_hex,pk_hex",
    _get_siggen_test_cases(),
)
def test_ml_dsa_siggen(
    tc_id: int,
    key_cls,
    seed_hex: str,
    msg_hex: str,
    ctx_hex: str | None,
    pk_hex: str,
) -> None:
    """Test ML-DSA pure signature generation round-trip per NIST FIPS 204 ACVP vectors."""
    signer = MLDSASigner(key_cls.from_seed_bytes(bytes.fromhex(seed_hex)))
    verifier = signer.public_key()
    if pk_hex:
        assert verifier.raw_public_key() == bytes.fromhex(pk_hex)

    msg_bytes = bytes.fromhex(msg_hex)
    ctx_bytes = bytes.fromhex(ctx_hex) if ctx_hex else None
    signature_bytes = signer.sign(message=msg_bytes, context=ctx_bytes)
    assert verifier.verify(signature_bytes, msg_bytes, context=ctx_bytes) is True, (
        f"Test {tc_id}: Round-trip verification FAILED"
    )


def test_sigver_rejects_empty_pk():
    """Missing/empty raw public key must fail cleanly with SerializationError."""
    with pytest.raises(SerializationError):
        MLDSACertificateVerifier.from_raw_public_key(b"")


def _test_keygen_level(level_name: str):
    """Shared keygen test body for FIPS 204 size compliance."""
    expected = {
        "ML-DSA-44": (1334, 54, 1312),
        "ML-DSA-65": (1974, 54, 1952),
        "ML-DSA-87": (2614, 54, 2592),
    }[level_name]
    expected_pub_der_size, expected_priv_der_size, expected_raw_pub_size = expected

    signer = MLDSASigner.generate(level=level_name)

    pub_der = signer.public_key_der()
    priv_der = signer.private_key_der()
    assert len(pub_der) == expected_pub_der_size
    assert len(priv_der) == expected_priv_der_size

    raw_pub = signer.public_key().raw_public_key()
    assert len(raw_pub) == expected_raw_pub_size

    pem_pub = signer.public_key_pem()
    verifier_pem = MLDSACertificateVerifier.from_public_key_pem(pem_pub)
    verifier_der = MLDSACertificateVerifier.from_public_key_der(pub_der)
    assert verifier_pem.raw_public_key() == verifier_der.raw_public_key()

    sig = signer.sign(b"test message for keygen validation")
    assert verifier_pem.verify(sig, b"test message for keygen validation") is True


def test_acvp_keygen_level_compliance_ml_dsa_44():
    _test_keygen_level("ML-DSA-44")


def test_acvp_keygen_level_compliance_ml_dsa_65():
    _test_keygen_level("ML-DSA-65")


def test_acvp_keygen_level_compliance_ml_dsa_87():
    _test_keygen_level("ML-DSA-87")
