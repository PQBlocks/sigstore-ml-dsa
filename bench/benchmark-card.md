# Benchmark Card — pqblocks-sigstore-ml-dsa

Benchmark command: `python bench/bench_verify_latency.py`

Baseline: raw `cryptography` hazmat mldsa v51.0.1

Hardware: Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz x8 | Linux 7.3.7-2-cachyos | Python 3.14.10

Iterations: 30 warm-up (excluded) + up to 1000 timed per side, wall-clock budget 30.0s per (level, size) per side

Output equality: verified per timed pair before timing (`ours verdict == baseline verdict` on identical inputs)


## Latency: Wrapper vs Raw Cryptography

| Case | Wrapper p50 (ms) | Wrapper p99 (ms) | Baseline p50 (ms) | Baseline p99 (ms) | Ratio | Equality | Target (<= 15 ms) |
|---|---|---|---|---|---|---|---|
| MLDSA44_msg0 | 0.056 | 0.102 | 0.055 | 0.101 | 1.0017 | OK | N/A |
| MLDSA44_msg1024 | 0.059 | 0.112 | 0.058 | 0.096 | 1.0104 | OK | N/A |
| MLDSA44_msg1048576 | 2.745 | 5.239 | 2.676 | 4.154 | 1.026 | OK | N/A |
| MLDSA44_msg16777216 | 42.553 | 63.066 | 42.770 | 55.999 | 0.9949 | OK | N/A |
| MLDSA65_msg0 | 0.091 | 0.117 | 0.090 | 0.121 | 1.0044 | OK | PASS |
| MLDSA65_msg1024 | 0.096 | 0.164 | 0.095 | 0.126 | 1.0039 | OK | PASS |
| MLDSA65_msg1048576 | 2.662 | 4.596 | 2.676 | 3.647 | 0.9946 | OK | N/A |
| MLDSA65_msg16777216 | 41.629 | 55.194 | 42.974 | 63.954 | 0.9687 | OK | N/A |
| MLDSA87_msg0 | 0.164 | 0.312 | 0.159 | 0.291 | 1.0272 | OK | N/A |
| MLDSA87_msg1024 | 0.163 | 0.302 | 0.161 | 0.300 | 1.0108 | OK | N/A |
| MLDSA87_msg1048576 | 2.716 | 3.292 | 2.724 | 4.147 | 0.9971 | OK | N/A |
| MLDSA87_msg16777216 | 42.783 | 62.299 | 42.763 | 57.557 | 1.0005 | OK | N/A |

Primary target (ML-DSA-65, 0 B): wrapper p99 = 0.117081 ms vs baseline p99 = 0.121035 ms -> PASS (<= 15 ms)

Wheel size: 14042 bytes (pqblocks_sigstore_ml_dsa-0.1.0-py3-none-any.whl) vs max 8388608 -> PASS

Raw runs: `bench/runs/*.json` (12 cases)
