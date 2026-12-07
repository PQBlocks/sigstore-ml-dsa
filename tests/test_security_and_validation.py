"""Security and validation regression tests for MLDSACertificateVerifier, JWK, DSSE PAE, and CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pqblocks_sigstore_ml_dsa import (
    DSSEEnvelopeError,
    MLDSACertificateVerifier,
    MLDSASigner,
    SerializationError,
    dsse_pae,
)

SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = SRC_DIR
    return subprocess.run(
        [sys.executable, "-m", "pqblocks_sigstore_ml_dsa.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def test_verifier_rejects_nested_verifier_and_duck_types():
    """MLDSACertificateVerifier must reject non-hazmat public keys (prevents false-positive verify)."""
    signer = MLDSASigner.generate("ML-DSA-65")
    verifier = signer.public_key()
    with pytest.raises(TypeError, match="ML-DSA public key"):
        MLDSACertificateVerifier(verifier)

    class FakeKey:
        def verify(self, sig, data, context=None):
            return False

    with pytest.raises(TypeError, match="ML-DSA public key"):
        MLDSACertificateVerifier(FakeKey())


def test_jwk_rejects_invalid_alg_and_mismatched_crv():
    """JWK loader rejects non-ML-DSA alg values, mismatched alg/crv, and mismatched x/pub."""
    signer = MLDSASigner.generate("ML-DSA-65")
    pub_jwk = signer.public_key().public_key_to_jwk()
    priv_jwk = signer.private_key_to_jwk()

    for bad_alg in ("RS256", "EdDSA", "none", "ML-DSA-44", 123):
        bad = dict(pub_jwk, alg=bad_alg)
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_jwk(bad)

        bad_priv = dict(priv_jwk, alg=bad_alg)
        with pytest.raises(SerializationError):
            MLDSASigner.from_private_key_jwk(bad_priv)

    with pytest.raises(SerializationError):
        MLDSACertificateVerifier.from_public_key_jwk(dict(pub_jwk, crv="ML-DSA-44"))

    with pytest.raises(SerializationError):
        MLDSASigner.from_private_key_jwk(dict(priv_jwk, crv="ML-DSA-87"))

    with pytest.raises(SerializationError):
        MLDSACertificateVerifier.from_public_key_jwk(dict(pub_jwk, pub="AAAA"))

    with pytest.raises(SerializationError):
        MLDSACertificateVerifier.from_public_key_jwk(dict(pub_jwk, x="not!valid!b64!", pub="not!valid!b64!"))


def test_jwk_accepts_pub_only_akp():
    """AKP public JWK with 'pub' field (without 'x') is accepted."""
    signer = MLDSASigner.generate("ML-DSA-44")
    jwk = signer.public_key().public_key_to_jwk()
    jwk.pop("x")
    loaded = MLDSACertificateVerifier.from_public_key_jwk(jwk)
    sig = signer.sign(b"akp-pub-only")
    assert loaded.verify(sig, b"akp-pub-only") is True


def test_dsse_pae_encoding():
    """DSSE PAE format matches secure-systems-lab/dsse v1 specification."""
    pae = dsse_pae("application/vnd.in-toto+json", b"hello")
    assert pae == b"DSSEv1 28 application/vnd.in-toto+json 5 hello"
    with pytest.raises(DSSEEnvelopeError):
        dsse_pae("", b"hello")
    with pytest.raises(DSSEEnvelopeError):
        dsse_pae("text/plain", "not-bytes")  # type: ignore[arg-type]


def test_cli_sign_and_verify_with_public_key_end_to_end(tmp_path: Path):
    """CLI `sign` -> `verify --public-key` performs full cryptographic verification."""
    signer = MLDSASigner.generate("ML-DSA-65")
    other = MLDSASigner.generate("ML-DSA-65")

    priv_pem = tmp_path / "priv.pem"
    pub_pem = tmp_path / "pub.pem"
    other_pub_pem = tmp_path / "other_pub.pem"
    artifact = tmp_path / "artifact.bin"
    envelope = tmp_path / "artifact.dsse.json"

    priv_pem.write_bytes(signer.private_key_pem())
    pub_pem.write_bytes(signer.public_key().public_key_pem())
    other_pub_pem.write_bytes(other.public_key().public_key_pem())
    artifact.write_bytes(b"release-tarball-sha256-payload")

    # Sign with explicit matching level and context
    res_sign = _run_cli([
        "sign",
        "--artifact", str(artifact),
        "--key", str(priv_pem),
        "--level", "ML-DSA-65",
        "--context", "release-v1",
        "--output", str(envelope),
    ])
    assert res_sign.returncode == 0, res_sign.stderr

    # Mismatched --level fails
    res_bad_lvl = _run_cli([
        "sign",
        "--artifact", str(artifact),
        "--key", str(priv_pem),
        "--level", "ML-DSA-44",
    ])
    assert res_bad_lvl.returncode == 1

    # Verify with matching public key & context succeeds
    res_ok = _run_cli([
        "verify",
        "--artifact", str(artifact),
        "--signature", str(envelope),
        "--public-key", str(pub_pem),
        "--context", "release-v1",
    ])
    assert res_ok.returncode == 0, res_ok.stderr
    detail = json.loads(res_ok.stdout)
    assert detail["verified"] is True
    assert detail["signature_verified"] is True

    # Wrong context fails
    res_bad_ctx = _run_cli([
        "verify",
        "--artifact", str(artifact),
        "--signature", str(envelope),
        "--public-key", str(pub_pem),
        "--context", "wrong-ctx",
    ])
    assert res_bad_ctx.returncode == 1

    # Wrong public key fails
    res_bad_key = _run_cli([
        "verify",
        "--artifact", str(artifact),
        "--signature", str(envelope),
        "--public-key", str(other_pub_pem),
        "--context", "release-v1",
    ])
    assert res_bad_key.returncode == 1
