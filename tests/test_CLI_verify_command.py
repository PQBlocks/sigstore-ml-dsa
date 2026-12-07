"""CLI `verify` command tests.

Contract:
  In:  --artifact FILE, --signature FILE (DSSE envelope), optional --rekor-log-id STR
  Out: exit 0/1 + JSON detail on stdout

Verify checks, within the contract's enumerated inputs:
  * artifact file exists and is readable
  * signature file exists, parses as JSON, is a well-formed DSSE envelope
     (payloadType non-empty str; signatures non-empty list; sig non-empty str)
  * envelope payload (base64-decoded) equals the artifact bytes (payload integrity)
  * optional --rekor-log-id STR is a non-empty Rekor log identifier

Cryptographic signature verification is exercised when `--public-key` is
supplied and directly via `MLDSACertificateVerifier.verify`.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization


@pytest.fixture
def temp_key_file():
    """Temporary ML-DSA-65 private key file (PKCS#8 PEM)."""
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


@pytest.fixture
def temp_artifact_file():
    """Temporary artifact file with content to verify."""
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".txt", delete=False) as f:
        f.write(b"Hello, CLI verify test!")
        artifact_path = f.name
    yield artifact_path
    Path(artifact_path).unlink(missing_ok=True)


@pytest.fixture
def temp_sig_file():
    """Temporary signature file path (does not exist yet)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        sig_path = f.name
    Path(sig_path).unlink(missing_ok=True)
    yield sig_path
    Path(sig_path).unlink(missing_ok=True)


def run_cli_sign(args: list[str]) -> subprocess.CompletedProcess:
    """Invoke the CLI sign command (produces a DSSE envelope JSON file)."""
    cmd = [sys.executable, "-m", "pqblocks_sigstore_ml_dsa.cli", "sign"] + args
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(os.path.dirname(__file__), "..", "src")
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)


def run_cli_verify(args: list[str]) -> subprocess.CompletedProcess:
    """Invoke the CLI verify command."""
    cmd = [sys.executable, "-m", "pqblocks_sigstore_ml_dsa.cli", "verify"] + args
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(os.path.dirname(__file__), "..", "src")
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)


def produce_envelope(artifact_file, key_file, sig_file):
    """Helper: sign an artifact so sig_file holds a valid DSSE envelope."""
    result = run_cli_sign([
        "--artifact", artifact_file,
        "--key", key_file,
        "--output", sig_file,
    ])
    assert result.returncode == 0, f"sign failed: {result.stderr}"
    assert Path(sig_file).exists()


# ---- Contract tests (named in spec §5 slice S10) ----


def test_cli_verify_valid(temp_artifact_file, temp_key_file, temp_sig_file):
    """S10: `verify --artifact FILE --signature FILE` exits 0 for a valid envelope."""
    produce_envelope(temp_artifact_file, temp_key_file, temp_sig_file)

    result = run_cli_verify([
        "--artifact", temp_artifact_file,
        "--signature", temp_sig_file,
    ])
    assert result.returncode == 0, f"stderr: {result.stderr}"

    detail = json.loads(result.stdout)
    assert detail["verified"] is True
    assert detail["payload_matched"] is True
    assert "payloadType" in detail
    assert detail["signature_count"] == 1


def test_cli_verify_invalid(temp_artifact_file, temp_sig_file):
    """S10: `verify --signature NONEXISTENT` exits 1 with a clear error."""
    result = run_cli_verify([
        "--artifact", temp_artifact_file,
        "--signature", "/nonexistent/signature.json",
    ])
    assert result.returncode != 0
    assert result.returncode == 1
    assert ("no such file" in result.stderr.lower()
            or "not found" in result.stderr.lower())


def test_cli_verify_rekor(temp_artifact_file, temp_key_file, temp_sig_file):
    """S10: `verify ... --rekor-log-id STR` exits 0 when a non-empty log id is given."""
    produce_envelope(temp_artifact_file, temp_key_file, temp_sig_file)

    result = run_cli_verify([
        "--artifact", temp_artifact_file,
        "--signature", temp_sig_file,
        "--rekor-log-id", "01234567-89ab-cdef-0123-456789abcdef",
    ])
    assert result.returncode == 0, f"stderr: {result.stderr}"

    detail = json.loads(result.stdout)
    assert detail["verified"] is True
    assert detail["rekor_log_id"] == "01234567-89ab-cdef-0123-456789abcdef"


# ---- Additional edge-case tests ----


def test_cli_verify_missing_artifact(temp_key_file, temp_sig_file):
    """S10: `verify --artifact NONEXISTENT` exits 1."""
    # Build a valid envelope in-process (sig_file holds it)
    from pqblocks_sigstore_ml_dsa import MLDSASigner
    from pqblocks_sigstore_ml_dsa.core import assemble_dsse
    signer = MLDSASigner.generate(level="ML-DSA-65")
    artifact_bytes = b"some artifact bytes"
    signature = signer.sign(artifact_bytes)
    envelope = assemble_dsse(signature, artifact_bytes, "application/vnd.in-toto+json")
    envelope["signatures"][0]["keyid"] = None
    Path(temp_sig_file).write_text(json.dumps(envelope))

    result = run_cli_verify([
        "--artifact", "/nonexistent/artifact.txt",
        "--signature", temp_sig_file,
    ])
    assert result.returncode != 0
    assert result.returncode == 1
    assert ("no such file" in result.stderr.lower()
            or "not found" in result.stderr.lower())


def test_cli_verify_rekor_empty_log_id(temp_artifact_file, temp_key_file, temp_sig_file):
    """S10: `verify --rekor-log-id ''` (empty) exits 1."""
    produce_envelope(temp_artifact_file, temp_key_file, temp_sig_file)

    result = run_cli_verify([
        "--artifact", temp_artifact_file,
        "--signature", temp_sig_file,
        "--rekor-log-id", "",
    ])
    assert result.returncode != 0
    assert result.returncode == 1
    assert "rekor" in result.stderr.lower() or "log" in result.stderr.lower()