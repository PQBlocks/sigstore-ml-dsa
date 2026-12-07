# Verification Evidence (`pqblocks-sigstore-ml-dsa`)

All checks below were executed directly against the final source tree using Python `3.14.10` and `cryptography==51.0.1`.

## 1. Full Test Suite (Unit, Interop, ACVP, Wycheproof, Packaging)

Command:
```bash
/tmp/pqblocks-py314-venv/bin/pytest -v
```
Result:
```text
362 passed in 6.75s
```

## 2. Project Wycheproof Breakdown

Command:
```bash
/tmp/pqblocks-py314-venv/bin/pytest -v -s tests/test_official_vectors.py
```
Result:
```text
=== Wycheproof ML-DSA Verify Summary ===
  mldsa_44_verify_test: 180/180 passed
  mldsa_65_verify_test: 210/210 passed
  mldsa_87_verify_test: 241/241 passed
  TOTAL: 631/631 passed
4 passed in 0.36s
```

## 3. Quickstart Example Execution

Command:
```bash
PYTHONPATH=src /tmp/pqblocks-py314-venv/bin/python examples/quickstart.py
```
Result:
```text
Quickstart ML-DSA-65 OK: sig_bytes=3309
```

## 4. Benchmark Execution

Command:
```bash
/tmp/pqblocks-py314-venv/bin/python bench/bench_verify_latency.py
```
Result:
```text
wheel: pqblocks_sigstore_ml_dsa-0.1.0-py3-none-any.whl = 14042 bytes (max 8388608)
MLDSA65_msg0: ours p50=0.091ms p99=0.117ms | baseline p50=0.090ms p99=0.121ms | ratio=1.0044 | equal=True
MLDSA65_msg1024: ours p50=0.096ms p99=0.164ms | baseline p50=0.095ms p99=0.126ms | ratio=1.0039 | equal=True
bench stage raw data collection complete.
```
