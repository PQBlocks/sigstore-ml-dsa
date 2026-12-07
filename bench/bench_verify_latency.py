"""ML-DSA verify latency benchmark — raw data collection & summary rendering.

Measures p50/p99 verify latency for the product wrapper
(``pqblocks_sigstore_ml_dsa.MLDSACertificateVerifier.verify``) against the raw
``cryptography`` hazmat path:

  * 4 message sizes: 0 B, 1 KiB, 1 MiB, 16 MiB
  * 3 levels: ML-DSA-44, ML-DSA-65, ML-DSA-87
  * same session, same hardware, same wall-clock
  * output-equality check on each timed pair
  * warm-up runs excluded and documented
  * hardware fingerprint on every raw run

Raw runs land in ``bench/runs/*.json``; ``bench/BENCHMARK-SUMMARY.json``,
``bench/benchmark-card.json``, and ``bench/benchmark-card.md`` are rendered
from those raw runs.
"""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from statistics import median

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as c_serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import pqblocks_sigstore_ml_dsa as pqml

BENCH = REPO_ROOT / "bench"
RUNS = BENCH / "runs"

MESSAGE_SIZES = [0, 1024, 1024 * 1024, 16 * 1024 * 1024]
LEVELS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
PRIVATE_KEY_CLASS = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
SIG_SIZE = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}

WARMUP_ITERS = 30
TIMED_ITERS = 1000
WALL_CLOCK_BUDGET_S = 30.0
MAX_WHEEL_BYTES = 8 * 1024 * 1024
TARGET_P99_MS = 15.0
TARGET_LEVEL = "ML-DSA-65"
TARGET_SIZES = {0, 1024}


def hardware_fingerprint() -> dict:
    fp = {
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
    }
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("model name"):
                    fp["cpu_model"] = line.split(":", 1)[1].strip()
                    break
    except OSError:
        fp["cpu_model"] = "unknown"
    freq_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    if freq_path.exists():
        try:
            khz = int(freq_path.read_text().strip())
            fp["cpu_freq_mhz"] = round(khz / 1000, 1)
            governor_path = freq_path.parent / "scaling_governor"
            if governor_path.exists():
                fp["governor"] = governor_path.read_text().strip()
        except (OSError, ValueError):
            pass
    return fp


def build_wheel(out_dir: Path) -> tuple[int, Path]:
    """Build the product wheel into out_dir and return (wheel size in bytes, wheel path)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    if importlib.util.find_spec("pip") and importlib.util.find_spec("setuptools"):
        cmd = [
            sys.executable, "-m", "pip", "wheel", ".",
            "--no-deps", "--no-build-isolation", "-w", str(out_dir),
            "--no-cache-dir", "--quiet",
        ]
    elif shutil.which("uv"):
        cmd = ["uv", "build", "--wheel", "--offline", "--out-dir", str(out_dir), str(REPO_ROOT)]
    else:
        cmd = [sys.executable, "-m", "build", "--wheel", "--outdir", str(out_dir), str(REPO_ROOT)]

    subprocess.run(cmd, cwd=REPO_ROOT, check=True, capture_output=True, text=True)
    wheels = sorted(out_dir.glob("*.whl"))
    if not wheels:
        raise RuntimeError("wheel build produced no artifact")
    wheel = wheels[-1]
    return wheel.stat().st_size, wheel


def run_one_pair(
    level: str, message: bytes, iterations: int, budget_s: float
) -> dict:
    """Run wrapper vs raw cryptography on the same (message, signature) pair."""
    priv = PRIVATE_KEY_CLASS[level].generate()
    pub = priv.public_key()
    pub_raw = pub.public_bytes(
        encoding=c_serialization.Encoding.Raw,
        format=c_serialization.PublicFormat.Raw,
    )
    signature = priv.sign(message)

    verifier = pqml.MLDSACertificateVerifier.from_raw_public_key(pub_raw)

    ours_verdict = verifier.verify(signature, message)
    try:
        pub.verify(signature, message)
        incumbent_verdict = True
    except InvalidSignature:
        incumbent_verdict = False
    output_equal = ours_verdict == incumbent_verdict

    for _ in range(WARMUP_ITERS):
        verifier.verify(signature, message)
        try:
            pub.verify(signature, message)
        except InvalidSignature:
            pass

    def _time(path: str) -> list[float]:
        samples: list[float] = []
        deadline = time.perf_counter() + budget_s
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            if path == "ours":
                verifier.verify(signature, message)
            else:
                try:
                    pub.verify(signature, message)
                except InvalidSignature:
                    pass
            t1 = time.perf_counter_ns()
            samples.append((t1 - t0) / 1e6)
            if time.perf_counter() > deadline:
                break
        return samples

    ours = _time("ours")
    incumbent = _time("incumbent")

    def pct(xs: list[float], q: float) -> float:
        xs = sorted(xs)
        idx = min(len(xs) - 1, max(0, int(round(q * len(xs) - 0.5))))
        return xs[idx]

    return {
        "level": level,
        "message_size_bytes": len(message),
        "iterations_ours": len(ours),
        "iterations_incumbent": len(incumbent),
        "p50_ms_ours": round(median(ours), 6),
        "p99_ms_ours": round(pct(ours, 0.99), 6),
        "p50_ms_incumbent": round(median(incumbent), 6),
        "p99_ms_incumbent": round(pct(incumbent, 0.99), 6),
        "ratio_ours_over_incumbent": round(median(ours) / max(1e-12, median(incumbent)), 4),
        "output_equality": output_equal,
        "ours_verdict": ours_verdict,
        "incumbent_verdict": incumbent_verdict,
    }


def main() -> None:
    import tempfile

    RUNS.mkdir(parents=True, exist_ok=True)
    fingerprint = hardware_fingerprint()
    fingerprint["cryptography_version"] = __import__("cryptography").__version__
    fingerprint["pqblocks_sigstore_ml_dsa_version"] = getattr(pqml, "__version__", "unknown")

    print(f"fingerprint: {json.dumps(fingerprint, sort_keys=True)}")

    with tempfile.TemporaryDirectory() as tmp_whl_dir:
        wheel_size, wheel_path = build_wheel(Path(tmp_whl_dir))
        wheel_name = wheel_path.name
    print(f"wheel: {wheel_name} = {wheel_size} bytes (max {MAX_WHEEL_BYTES})")

    signer_sanity = pqml.MLDSASigner.generate("ML-DSA-65")
    _msg = b"sanity-check-payload"
    assert signer_sanity.public_key().verify(signer_sanity.sign(_msg), _msg), "sanity verify failed"

    raw_runs: list[dict] = []
    seed = int(time.time())
    for level in LEVELS:
        for size in MESSAGE_SIZES:
            message = os.urandom(size) if size else b""
            t_start = time.time()
            result = run_one_pair(level, message, TIMED_ITERS, WALL_CLOCK_BUDGET_S)
            case_id = f"{level.replace('-', '')}_msg{size}"
            raw = {
                "case_id": case_id,
                "implementation": "pqblocks-sigstore-ml-dsa",
                "implementation_version": fingerprint["pqblocks_sigstore_ml_dsa_version"],
                "baseline_implementation": "cryptography-hazmat-mldsa (raw)",
                "baseline_version": fingerprint["cryptography_version"],
                "level": level,
                "message_size_bytes": size,
                "signature_size_bytes": SIG_SIZE[level],
                "full_parameters": {
                    "warmup_iters": WARMUP_ITERS,
                    "timed_iters_target": TIMED_ITERS,
                    "wall_clock_budget_s_per_side": WALL_CLOCK_BUDGET_S,
                    "context": None,
                },
                "seed": seed,
                "wall_clock": t_start,
                "elapsed_s": round(time.time() - t_start, 3),
                "hardware_fingerprint": fingerprint,
                "result": result,
            }
            path = RUNS / f"{case_id}.json"
            path.write_text(json.dumps(raw, indent=2) + "\n")
            raw_runs.append(raw)
            print(
                f"{case_id}: ours p50={result['p50_ms_ours']:.3f}ms p99={result['p99_ms_ours']:.3f}ms"
                f" | baseline p50={result['p50_ms_incumbent']:.3f}ms p99={result['p99_ms_incumbent']:.3f}ms"
                f" | ratio={result['ratio_ours_over_incumbent']} | equal={result['output_equality']}"
            )

    render_card(raw_runs, wheel_size, wheel_name, fingerprint)
    print("bench stage raw data collection complete.")


def render_card(
    raw_runs: list[dict], wheel_size: int, wheel_name: str, fingerprint: dict
) -> None:
    """Render BENCHMARK-SUMMARY.json + benchmark-card.{json,md} from raw runs."""
    primary = [r for r in raw_runs if r["level"] == TARGET_LEVEL and r["message_size_bytes"] == 0]
    primary_p99 = primary[0]["result"]["p99_ms_ours"] if primary else None
    primary_inc_p99 = primary[0]["result"]["p99_ms_incumbent"] if primary else None

    cases = []
    for r in raw_runs:
        is_target_case = r["level"] == TARGET_LEVEL and r["message_size_bytes"] in TARGET_SIZES
        cases.append({
            "case_id": r["case_id"],
            "level": r["level"],
            "message_size_bytes": r["message_size_bytes"],
            "p50_ms_ours": r["result"]["p50_ms_ours"],
            "p99_ms_ours": r["result"]["p99_ms_ours"],
            "p50_ms_incumbent": r["result"]["p50_ms_incumbent"],
            "p99_ms_incumbent": r["result"]["p99_ms_incumbent"],
            "ratio_ours_over_incumbent": r["result"]["ratio_ours_over_incumbent"],
            "output_equality": r["result"]["output_equality"],
            "is_target_case": is_target_case,
            "target_p99_ms": TARGET_P99_MS if is_target_case else None,
            "target_pass": (r["result"]["p99_ms_ours"] <= TARGET_P99_MS) if is_target_case else None,
            "wall_clock": r["wall_clock"],
            "hardware_fingerprint": r["hardware_fingerprint"],
            "raw_run": f"bench/runs/{r['case_id']}.json",
        })

    target_cases = [c for c in cases if c["is_target_case"]]
    all_target_pass = all(c["target_pass"] for c in target_cases) if target_cases else False
    all_equal = all(c["output_equality"] for c in cases)
    wheel_pass = wheel_size <= MAX_WHEEL_BYTES

    summary = {
        "package": "pqblocks-sigstore-ml-dsa",
        "product_class": "SOFTWARE",
        "target_condition": (
            "p99 verify latency <= 15 ms for ML-DSA-65 per-signature workloads "
            "(0 B, 1 KiB); wheel size <= 8 MB"
        ),
        "baseline": "cryptography hazmat mldsa (raw)",
        "baseline_version": fingerprint["cryptography_version"],
        "product_version": fingerprint["pqblocks_sigstore_ml_dsa_version"],
        "benchmark_command": "python bench/bench_verify_latency.py",
        "iterations": {
            "warmup_excluded": WARMUP_ITERS,
            "timed_target": TIMED_ITERS,
            "wall_clock_budget_s_per_side": WALL_CLOCK_BUDGET_S,
        },
        "hardware_fingerprint": fingerprint,
        "wheel_size_bytes": wheel_size,
        "wheel_name": wheel_name,
        "max_wheel_bytes": MAX_WHEEL_BYTES,
        "target_condition_pass": primary_p99 is not None and primary_p99 <= TARGET_P99_MS,
        "primary_p99_ms_ours": primary_p99,
        "primary_p99_ms_baseline": primary_inc_p99,
        "target_metric_cases": [c["case_id"] for c in target_cases],
        "all_target_cases_pass": all_target_pass,
        "all_cases_output_equal": all_equal,
        "wheel_pass": wheel_pass,
        "cases": cases,
    }
    (BENCH / "BENCHMARK-SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n")
    (BENCH / "benchmark-card.json").write_text(json.dumps(summary, indent=2) + "\n")

    md = [
        "# Benchmark Card — pqblocks-sigstore-ml-dsa\n",
        f"Benchmark command: `{summary['benchmark_command']}`\n",
        f"Baseline: raw `cryptography` hazmat mldsa v{fingerprint['cryptography_version']}\n",
        f"Hardware: {fingerprint.get('cpu_model', 'unknown')} x{fingerprint.get('cpu_count', '?')} | {fingerprint.get('system', '')} {fingerprint.get('release', '')} | Python {fingerprint.get('python', '')}\n",
        f"Iterations: {WARMUP_ITERS} warm-up (excluded) + up to {TIMED_ITERS} timed per side, wall-clock budget {WALL_CLOCK_BUDGET_S}s per (level, size) per side\n",
        "Output equality: verified per timed pair before timing (`ours verdict == baseline verdict` on identical inputs)\n",
        "\n## Latency: Wrapper vs Raw Cryptography\n",
        "| Case | Wrapper p50 (ms) | Wrapper p99 (ms) | Baseline p50 (ms) | Baseline p99 (ms) | Ratio | Equality | Target (<= 15 ms) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for c in cases:
        target_col = ("PASS" if c["target_pass"] else "FAIL") if c["is_target_case"] else "N/A"
        md.append(
            f"| {c['case_id']} | {c['p50_ms_ours']:.3f} | {c['p99_ms_ours']:.3f} "
            f"| {c['p50_ms_incumbent']:.3f} | {c['p99_ms_incumbent']:.3f} "
            f"| {c['ratio_ours_over_incumbent']} | {'OK' if c['output_equality'] else 'MISMATCH'} "
            f"| {target_col} |"
        )
    md.append(
        f"\nPrimary target (ML-DSA-65, 0 B): wrapper p99 = {primary_p99} ms vs baseline p99 = {primary_inc_p99} ms -> "
        f"{'PASS' if summary['target_condition_pass'] else 'FAIL'} (<= 15 ms)\n"
    )
    md.append(f"Wheel size: {wheel_size} bytes ({wheel_name}) vs max {MAX_WHEEL_BYTES} -> {'PASS' if wheel_pass else 'FAIL'}\n")
    md.append(f"Raw runs: `bench/runs/*.json` ({len(raw_runs)} cases)\n")
    (BENCH / "benchmark-card.md").write_text("\n".join(md))


if __name__ == "__main__":
    main()
