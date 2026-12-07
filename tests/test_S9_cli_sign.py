"""CLI `sign` command tests."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization


# Fixture: a temporary ML-DSA-65 private key file (PEM/PKCS#8)
@pytest.fixture
def temp_key_file():
    from pqblocks_sigstore_ml_dsa import MLDSASigner
    signer = MLDSASigner.generate(level="ML-DSA-65")
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".pem", delete=False) as f:
        f.write(signer.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        key_path = f.name
    yield key_path
    Path(key_path).unlink(missing_ok=True)


# Fixture: a temporary artifact file with content to sign
@pytest.fixture
def temp_artifact_file():
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".txt", delete=False) as f:
        f.write(b"Hello, CLI sign test!")
        artifact_path = f.name
    yield artifact_path
    Path(artifact_path).unlink(missing_ok=True)


# Fixture: temporary output file path (doesn't exist yet)
@pytest.fixture
def temp_output_file():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        output_path = f.name
    Path(output_path).unlink(missing_ok=True)
    yield output_path
    Path(output_path).unlink(missing_ok=True)


def run_cli_sign(args: list[str]) -> subprocess.CompletedProcess:
    """Helper to invoke the CLI sign command."""
    cmd = [sys.executable, "-m", "pqblocks_sigstore_ml_dsa.cli", "sign"] + args
    # Pass PYTHONPATH so the subprocess can find the src/ directory
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(os.path.dirname(__file__), "..", "src")
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)


# ---- S9 Contract Tests ----

def test_cli_sign_basic(temp_artifact_file, temp_key_file, temp_output_file):
    """S9: `sign --artifact FILE --key FILE --output FILE` writes a valid DSSE envelope."""
    result = run_cli_sign([
        "--artifact", temp_artifact_file,
        "--key", temp_key_file,
        "--output", temp_output_file,
    ])
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert Path(temp_output_file).exists()

    # Parse and validate DSSE envelope structure
    with open(temp_output_file) as f:
        envelope = json.load(f)

    # DSSE envelope must have required fields (per S7)
    assert "payload" in envelope
    assert "payloadType" in envelope
    assert "signatures" in envelope
    assert isinstance(envelope["signatures"], list)
    assert len(envelope["signatures"]) == 1
    assert "sig" in envelope["signatures"][0]
    assert "keyid" in envelope["signatures"][0]


def test_cli_sign_context(temp_artifact_file, temp_key_file, temp_output_file):
    """S9: `sign --context STR` includes context in the signing operation."""
    context_str = "my-test-context"
    result = run_cli_sign([
        "--artifact", temp_artifact_file,
        "--key", temp_key_file,
        "--context", context_str,
        "--output", temp_output_file,
    ])
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert Path(temp_output_file).exists()

    # Verify the produced envelope can be verified with the same context
    with open(temp_output_file) as f:
        envelope = json.load(f)

    # Import verification utilities to test round-trip
    from pqblocks_sigstore_ml_dsa import MLDSACertificateVerifier

    # Load the public key from the private key file
    from pqblocks_sigstore_ml_dsa import MLDSASigner
    signer_for_verify = MLDSASigner.from_private_key_pem(Path(temp_key_file).read_bytes())
    verifier = signer_for_verify.public_key()

    # The envelope should verify with the same context
    payload = envelope["payload"]
    # payload is base64 encoded in DSSE
    import base64
    payload_bytes = base64.b64decode(payload)
    sig_b64 = envelope["signatures"][0]["sig"]
    signature = base64.b64decode(sig_b64)

    assert verifier.verify(signature, payload_bytes, context=context_str) is True


def test_cli_sign_invalid_level(temp_artifact_file, temp_output_file):
    """S9: `sign --level INVALID` exits non-zero with clear error."""
    # Generate a key at ML-DSA-65
    from pqblocks_sigstore_ml_dsa import MLDSASigner
    signer = MLDSASigner.generate(level="ML-DSA-65")
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".pem", delete=False) as f:
        f.write(signer.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        key_path = f.name

    try:
        result = run_cli_sign([
            "--artifact", temp_artifact_file,
            "--key", key_path,
            "--level", "ML-DSA-999",  # invalid level
            "--output", temp_output_file,
        ])
        assert result.returncode != 0, "Expected non-zero exit for invalid level"
        assert "ML-DSA-999" in result.stderr or "invalid" in result.stderr.lower()
    finally:
        Path(key_path).unlink(missing_ok=True)


def test_cli_sign_missing_key(temp_artifact_file, temp_output_file):
    """S9: `sign --key NONEXISTENT` exits non-zero with clear error."""
    result = run_cli_sign([
        "--artifact", temp_artifact_file,
        "--key", "/nonexistent/key.pem",
        "--output", temp_output_file,
    ])
    assert result.returncode != 0, "Expected non-zero exit for missing key file"
    assert "no such file" in result.stderr.lower() or "not found" in result.stderr.lower()


# ---- Additional edge-case tests ----

def test_cli_sign_stdout_output(temp_artifact_file, temp_key_file):
    """S9: `sign` without --output writes DSSE envelope JSON to stdout."""
    result = run_cli_sign([
        "--artifact", temp_artifact_file,
        "--key", temp_key_file,
    ])
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert result.stdout.strip()  # JSON on stdout

    envelope = json.loads(result.stdout)
    assert "payload" in envelope
    assert "payloadType" in envelope
    assert "signatures" in envelope


def test_cli_sign_missing_artifact(temp_key_file, temp_output_file):
    """S9: `sign --artifact NONEXISTENT` exits non-zero."""
    result = run_cli_sign([
        "--artifact", "/nonexistent/artifact.txt",
        "--key", temp_key_file,
        "--output", temp_output_file,
    ])
    assert result.returncode != 0
    assert "no such file" in result.stderr.lower() or "not found" in result.stderr.lower()


def test_cli_sign_invalid_key_format(temp_artifact_file, temp_output_file):
    """S9: `sign --key INVALID_PEM` exits non-zero with clear error."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write("-----BEGIN PRIVATE KEY-----\nNOT A REAL KEY\n-----END PRIVATE KEY-----\n")
        bad_key = f.name

    try:
        result = run_cli_sign([
            "--artifact", temp_artifact_file,
            "--key", bad_key,
            "--output", temp_output_file,
        ])
        assert result.returncode != 0
        assert "malformed" in result.stderr.lower() or "invalid" in result.stderr.lower() or "pem" in result.stderr.lower()
    finally:
        Path(bad_key).unlink(missing_ok=True)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
