"""Rekor inclusion metadata verification for ML-DSA Sigstore envelopes.

Verifies that a DSSE envelope and a Rekor log entry metadata object
(``uuid``, ``integratedTime``, ``logIndex``) are structurally well-formed.
Malformed or mismatched inputs fail verification by returning ``False``;
only non-dict arguments raise ``TypeError``.
"""

from datetime import datetime
from typing import Any, Dict


def _is_valid_iso_datetime(dt_str: str) -> bool:
    """Return True if string parses as an ISO 8601 datetime (with offset or Z)."""
    try:
        datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def verify_rekor_inclusion(
    envelope: Dict[str, Any],
    rekor_entry: Dict[str, Any],
) -> bool:
    """Verify that a DSSE envelope and Rekor entry are structurally valid.

    Any malformed or mismatched structure is a failed verification (returns
    ``False``), not an exception. Only non-dict arguments raise ``TypeError``.

    Args:
        envelope: DSSE envelope dict (``payload``, ``payloadType``, ``signatures``).
        rekor_entry: Rekor log entry dict with ``uuid``, ``integratedTime``,
            ``logIndex``.

    Returns:
        True if both structures are present and well-formed (envelope carries
        at least one non-empty signature, entry carries ``uuid``, valid ISO 8601
        ``integratedTime``, and positive ``logIndex``). False otherwise.

    Raises:
        TypeError: If either argument is not a dict.
    """
    if not isinstance(envelope, dict):
        raise TypeError(f"envelope must be a dict, got {type(envelope).__name__}")
    if not isinstance(rekor_entry, dict):
        raise TypeError(
            f"rekor_entry must be a dict, got {type(rekor_entry).__name__}"
        )

    # --- DSSE envelope shape ---
    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        return False
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return False
    for sig in signatures:
        if not isinstance(sig, dict):
            return False
        sig_value = sig.get("sig")
        if not isinstance(sig_value, str) or not sig_value:
            return False

    # --- Rekor entry shape ---
    uuid = rekor_entry.get("uuid")
    if not isinstance(uuid, str) or not uuid:
        return False
    integrated_time = rekor_entry.get("integratedTime")
    if not isinstance(integrated_time, str) or not _is_valid_iso_datetime(integrated_time):
        return False
    log_index = rekor_entry.get("logIndex")
    if not isinstance(log_index, int) or isinstance(log_index, bool) or log_index <= 0:
        return False

    return True
