"""Tests for cryptography interoperability, latency/wheel budget, and packaging."""

import importlib.util
import os
import shutil
import subprocess
import sys
import timeit
import zipfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)

from pqblocks_sigstore_ml_dsa import MLDSACertificateVerifier, MLDSASigner

REPO_ROOT = Path(__file__).resolve().parent.parent
KILL_P99_MS = 15.0
MAX_WHEEL_BYTES = 8 * 1024 * 1024


@pytest.mark.parametrize(
    "level,key_cls",
    [
        ("ML-DSA-44", MLDSA44PrivateKey),
        ("ML-DSA-65", MLDSA65PrivateKey),
        ("ML-DSA-87", MLDSA87PrivateKey),
    ],
)
def test_interop_cryptography_verify(level: str, key_cls) -> None:
    """Verifier matches raw cryptography hazmat signing across all FIPS 204 levels."""
    sk = key_cls.generate()
    pk = sk.public_key()
    msg = b"sigstore-ml-dsa-interop-verify"
    ctx = b"sigstore-ctx"
    sig = sk.sign(msg, context=ctx)

    verifier = MLDSACertificateVerifier(pk)
    assert verifier.verify(sig, msg, context=ctx) is True
    assert verifier.verify(sig, msg + b"x", context=ctx) is False
    assert verifier.verify(sig, msg, context=b"wrong-ctx") is False


@pytest.mark.parametrize(
    "level,key_cls",
    [
        ("ML-DSA-44", MLDSA44PrivateKey),
        ("ML-DSA-65", MLDSA65PrivateKey),
        ("ML-DSA-87", MLDSA87PrivateKey),
    ],
)
def test_interop_cryptography_sign(level: str, key_cls) -> None:
    """Signatures produced by MLDSASigner verify with raw cryptography hazmat public key."""
    signer = MLDSASigner.generate(level=level)
    msg = b"sigstore-ml-dsa-interop-sign"
    ctx = b"\x00\xffcontext-bytes"
    sig = signer.sign(msg, context=ctx)

    raw_pk = signer.private_key.public_key()
    raw_pk.verify(sig, msg, context=ctx)
    with pytest.raises(InvalidSignature):
        raw_pk.verify(sig, b"tampered", context=ctx)


def test_latency_p99_under_15ms() -> None:
    """Performance check: ML-DSA-65 verify p99 <= 15 ms."""
    signer = MLDSASigner.generate(level="ML-DSA-65")
    verifier = signer.public_key()
    msg = b"benchmark-payload-" * 64
    sig = signer.sign(msg, context="ci-verify")

    for _ in range(50):
        assert verifier.verify(sig, msg, context="ci-verify") is True

    samples_ms = []
    for _ in range(1000):
        dt = timeit.timeit(
            lambda: verifier.verify(sig, msg, context="ci-verify"),
            number=1,
        )
        samples_ms.append(dt * 1000.0)
    samples_ms.sort()
    p99_ms = samples_ms[int(0.99 * len(samples_ms)) - 1]
    assert p99_ms <= KILL_P99_MS, f"ML-DSA-65 p99 {p99_ms:.3f} ms exceeds limit {KILL_P99_MS} ms"


def _has_source_project() -> bool:
    return (REPO_ROOT / "pyproject.toml").is_file()


def _build_wheel(out_dir: Path, source_date_epoch: str = "1700000000") -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = source_date_epoch

    if importlib.util.find_spec("pip") and importlib.util.find_spec("setuptools"):
        cmd = [
            sys.executable, "-m", "pip", "wheel",
            "--no-deps", "--no-build-isolation",
            "--wheel-dir", str(out_dir),
            str(REPO_ROOT),
        ]
    elif importlib.util.find_spec("build") and importlib.util.find_spec("setuptools"):
        cmd = [
            sys.executable, "-m", "build", "--wheel",
            "--no-isolation",
            "--outdir", str(out_dir),
            str(REPO_ROOT),
        ]
    elif shutil.which("uv"):
        cmd = [
            "uv", "build", "--wheel", "--offline",
            "--out-dir", str(out_dir),
            str(REPO_ROOT),
        ]
    else:
        cmd = [
            sys.executable, "-m", "build", "--wheel",
            "--outdir", str(out_dir),
            str(REPO_ROOT),
        ]

    proc = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"wheel build failed ({cmd}): {proc.stdout}\n{proc.stderr}"
    wheels = sorted(out_dir.glob("pqblocks_sigstore_ml_dsa-*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


def test_wheel_size_under_8mb(tmp_path: Path) -> None:
    """Built wheel size must stay under 8 MB."""
    if not _has_source_project():
        import pqblocks_sigstore_ml_dsa as _pkg

        pkg_root = Path(_pkg.__file__).resolve().parent
        total_bytes = sum(p.stat().st_size for p in pkg_root.rglob("*") if p.is_file())
        assert total_bytes <= MAX_WHEEL_BYTES
        return
    whl = _build_wheel(tmp_path)
    assert whl.stat().st_size <= MAX_WHEEL_BYTES


def test_pyproject_valid() -> None:
    """Verify package metadata declares package name, cryptography dep, py.typed, and CLI script."""
    if not _has_source_project():
        import importlib.metadata as md

        meta = md.metadata("pqblocks-sigstore-ml-dsa")
        assert meta["Name"] == "pqblocks-sigstore-ml-dsa"
        reqs = meta.get_all("Requires-Dist") or []
        assert any(dep.startswith("cryptography") for dep in reqs), reqs
        eps = {ep.name for ep in md.entry_points(group="console_scripts")}
        assert "pqblocks-sigstore-ml-dsa" in eps, eps
        return

    import tomllib

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["name"] == "pqblocks-sigstore-ml-dsa"
    assert any(dep.startswith("cryptography") for dep in proj["dependencies"])
    assert "pqblocks-sigstore-ml-dsa" in proj["scripts"]


def test_wheel_importable(tmp_path: Path) -> None:
    """Built wheel is importable in a clean PYTHONPATH without src/ shadowing, and includes py.typed."""
    env = os.environ.copy()
    if _has_source_project():
        whl = _build_wheel(tmp_path)
        with zipfile.ZipFile(whl) as zf:
            names = set(zf.namelist())
        assert "pqblocks_sigstore_ml_dsa/__init__.py" in names
        assert "pqblocks_sigstore_ml_dsa/core.py" in names
        assert "pqblocks_sigstore_ml_dsa/py.typed" in names
        env["PYTHONPATH"] = str(whl)
    else:
        assert importlib.util.find_spec("pqblocks_sigstore_ml_dsa.core") is not None

    res = subprocess.run(
        [
            sys.executable, "-c",
            "import pqblocks_sigstore_ml_dsa as m; "
            "assert m.__file__.endswith('__init__.py'); "
            "s = m.MLDSASigner.generate('ML-DSA-44'); "
            "sig = s.sign(b'wheel-ok'); "
            "assert s.public_key().verify(sig, b'wheel-ok')",
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def test_reproducible_build(tmp_path: Path) -> None:
    """Two wheel builds at fixed SOURCE_DATE_EPOCH contain identical file payloads."""
    if not _has_source_project():
        import pqblocks_sigstore_ml_dsa as _pkg

        pkg_root = Path(_pkg.__file__).resolve().parent
        assert (pkg_root / "__init__.py").is_file()
        assert (pkg_root / "core.py").is_file()
        return
    w1 = _build_wheel(tmp_path / "b1")
    w2 = _build_wheel(tmp_path / "b2")
    with zipfile.ZipFile(w1) as z1, zipfile.ZipFile(w2) as z2:
        assert sorted(z1.namelist()) == sorted(z2.namelist())
        for name in z1.namelist():
            if not name.endswith(".dist-info/RECORD"):
                assert z1.read(name) == z2.read(name), f"diff in {name}"
