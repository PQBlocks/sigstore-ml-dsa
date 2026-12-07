# Benchmarks (`pqblocks-sigstore-ml-dsa`)

## Methodology

Benchmarks compare `pqblocks_sigstore_ml_dsa.MLDSACertificateVerifier.verify` (wrapper) directly against `cryptography.hazmat.primitives.asymmetric.mldsa` (raw baseline) on identical `(public_key, message, signature)` pairs in the same process:

- **Command**: `python bench/bench_verify_latency.py`
- **Hardware**: `Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz` (`8` logical CPUs, `Linux 7.3.7-2-cachyos`, `x86_64`)
- **Runtime**: Python `3.14.10`, `cryptography==51.0.1`, `pqblocks-sigstore-ml-dsa==0.1.0`
- **Protocol**: 30 warm-up iterations (excluded) + up to 1,000 timed iterations per side (`30.0s` wall-clock cap per case), with pre-timing output-equality verification on every pair.

## Verification Latency Results

| Case | Message Size | Wrapper p50 (ms) | Wrapper p99 (ms) | Baseline p50 (ms) | Baseline p99 (ms) | Median Ratio | Output Equality |
|---|---:|---:|---:|---:|---:|---:|---|
| `MLDSA44_msg0` | 0 B | 0.056 | 0.102 | 0.055 | 0.101 | 1.0017 | OK |
| `MLDSA44_msg1024` | 1 KiB | 0.059 | 0.112 | 0.058 | 0.096 | 1.0104 | OK |
| `MLDSA44_msg1048576` | 1 MiB | 2.745 | 5.239 | 2.676 | 4.154 | 1.0260 | OK |
| `MLDSA44_msg16777216` | 16 MiB | 42.553 | 63.066 | 42.770 | 55.999 | 0.9949 | OK |
| `MLDSA65_msg0` | 0 B | 0.091 | 0.117 | 0.090 | 0.121 | 1.0044 | OK |
| `MLDSA65_msg1024` | 1 KiB | 0.096 | 0.164 | 0.095 | 0.126 | 1.0039 | OK |
| `MLDSA65_msg1048576` | 1 MiB | 2.662 | 4.596 | 2.676 | 3.647 | 0.9946 | OK |
| `MLDSA65_msg16777216` | 16 MiB | 41.629 | 55.194 | 42.974 | 63.954 | 0.9687 | OK |
| `MLDSA87_msg0` | 0 B | 0.164 | 0.312 | 0.159 | 0.291 | 1.0272 | OK |
| `MLDSA87_msg1024` | 1 KiB | 0.163 | 0.302 | 0.161 | 0.300 | 1.0108 | OK |
| `MLDSA87_msg1048576` | 1 MiB | 2.716 | 3.292 | 2.724 | 4.147 | 0.9971 | OK |
| `MLDSA87_msg16777216` | 16 MiB | 42.783 | 62.299 | 42.763 | 57.557 | 1.0005 | OK |

## Artifact Size & Target Checks

- **ML-DSA-65 per-signature p99 target (`<= 15 ms`)**:
  - `0 B`: `0.117 ms` (**PASS**)
  - `1 KiB`: `0.164 ms` (**PASS**)
- **Wheel size (`<= 8 MiB`)**: `14,042 bytes` (`pqblocks_sigstore_ml_dsa-0.1.0-py3-none-any.whl`) (**PASS**)
- **Raw data**: `bench/runs/*.json`, `bench/BENCHMARK-SUMMARY.json`, `bench/benchmark-card.json`
