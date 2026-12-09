"""Official Project Wycheproof ML-DSA verification test harness.

Loads Wycheproof vector sets (mldsa_44_verify_test, mldsa_65_verify_test,
mldsa_87_verify_test) from the local PQC vector cache. Every invalid-vector
case must return False (or raise documented SerializationError/ValueError on
malformed public keys / oversized >255-byte contexts), never an unhandled crash.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from pqblocks_sigstore_ml_dsa import MLDSACertificateVerifier
from pqblocks_sigstore_ml_dsa.core import SerializationError

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from vector_fixtures import load_wycheproof_groups

VERIFY_SETS = [
    "mldsa_44_verify_test",
    "mldsa_65_verify_test",
    "mldsa_87_verify_test",
]


def _run_verify_set(set_name, groups):
    """Run verification for all tests in a Wycheproof set.

    Returns (passed, failed, total, errors) where errors is list of (tcId, exception).
    """
    passed = 0
    failed = 0
    total = 0
    errors = []

    for group_idx, group in enumerate(groups):
        pk_hex = group.get("publicKey")
        if not pk_hex:
            errors.append((f"group{group_idx}", ValueError("group missing publicKey")))
            continue

        try:
            pk_bytes = bytes.fromhex(pk_hex)
            verifier = MLDSACertificateVerifier.from_raw_public_key(pk_bytes)
        except SerializationError:
            # Malformed public key: every case in this group must be an invalid case
            for test in group.get("tests", []):
                tc_id = test.get("tcId", f"group{group_idx}_unknown")
                total += 1
                if test.get("result") == "valid":
                    failed += 1
                    errors.append((tc_id, ValueError("valid case had unparseable public key")))
                else:
                    passed += 1
            continue
        except Exception as e:
            errors.append((f"group{group_idx}", e))
            continue

        for test in group.get("tests", []):
            tc_id = test.get("tcId", f"group{group_idx}_unknown")
            total += 1

            msg_hex = test.get("msg", "")
            sig_hex = test.get("sig", "")
            expected = test.get("result", "invalid")

            try:
                msg_bytes = bytes.fromhex(msg_hex)
                sig_bytes = bytes.fromhex(sig_hex)

                ctx_hex = test.get("ctx")
                ctx_bytes = bytes.fromhex(ctx_hex) if ctx_hex else None

                try:
                    result = verifier.verify(sig_bytes, msg_bytes, context=ctx_bytes)
                except ValueError as exc:
                    if expected == "valid":
                        failed += 1
                        errors.append((tc_id, exc))
                        continue
                    result = False

                if expected == "valid":
                    if result is True:
                        passed += 1
                    else:
                        failed += 1
                else:
                    if result is False:
                        passed += 1
                    else:
                        failed += 1

            except Exception as e:
                failed += 1
                errors.append((tc_id, e))

    return passed, failed, total, errors


class TestWycheproofVerify:
    """Wycheproof ML-DSA verification test vectors."""

    @pytest.mark.parametrize("set_name", VERIFY_SETS)
    def test_wycheproof_verify_set(self, set_name):
        """Run all test cases in a Wycheproof ML-DSA verify set."""
        try:
            groups = load_wycheproof_groups(set_name)
        except FileNotFoundError as exc:
            pytest.skip(f"External Wycheproof vectors unavailable: {exc}")
        assert groups, f"no groups loaded for {set_name}"

        passed, failed, total, errors = _run_verify_set(set_name, groups)

        assert failed == 0, (
            f"{set_name}: {failed}/{total} tests failed; errors: {errors[:5]}"
        )
        assert errors == [], (
            f"{set_name}: unhandled exceptions in {len(errors)} test(s); first: {errors[:3]}"
        )
        assert passed == total, (
            f"{set_name}: {passed}/{total} passed (expected all)"
        )

    def test_wycheproof_verify_summary(self):
        """Verify pass/fail counts across all three ML-DSA security levels."""
        summary = {}
        grand_total = 0
        grand_passed = 0
        all_errors = []

        for set_name in VERIFY_SETS:
            try:
                groups = load_wycheproof_groups(set_name)
            except FileNotFoundError as exc:
                pytest.skip(f"External Wycheproof vectors unavailable: {exc}")
            passed, failed, total, errors = _run_verify_set(set_name, groups)
            summary[set_name] = {"passed": passed, "failed": failed, "total": total}
            grand_total += total
            grand_passed += passed
            all_errors.extend((f"{set_name}:{tc_id}", exc) for tc_id, exc in errors)

        print("\n=== Wycheproof ML-DSA Verify Summary ===")
        for set_name, counts in summary.items():
            print(f"  {set_name}: {counts['passed']}/{counts['total']} passed")
        print(f"  TOTAL: {grand_passed}/{grand_total} passed")

        assert all_errors == [], f"unhandled exceptions: {all_errors[:5]}"
        assert grand_passed == grand_total, f"{grand_passed}/{grand_total} passed"
