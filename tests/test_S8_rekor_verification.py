"""Rekor inclusion metadata verification tests for ML-DSA Sigstore integration."""
import pytest
from datetime import datetime, timezone

from pqblocks_sigstore_ml_dsa.rekor import verify_rekor_inclusion


# ---- Sample fixture data ----

MOCK_UUID = "a1b2c3d4-e5f6-7890-1234-567890abcdef"
MOCK_INTEGRATED_TIME = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc).isoformat()
MOCK_LOG_INDEX = 1001

MOCK_REKOR_ENTRY = {
    "uuid": MOCK_UUID,
    "integratedTime": MOCK_INTEGRATED_TIME,
    "logIndex": MOCK_LOG_INDEX,
    "logUrl": "https://rekor.io/log/1001",
    "signer": "ml-dsa-65",
}

MOCK_DSSE_ENVELOPE = {
    "payload": "base64encodedpayload==",
    "payloadType": "application/vnd.in-toto+json",
    "signatures": [
        {"sig": "base64encodedsignature==", "keyid": None}
    ],
}


@pytest.fixture
def valid_rekor_entry():
    return MOCK_REKOR_ENTRY.copy()


@pytest.fixture
def valid_dsse_envelope():
    return MOCK_DSSE_ENVELOPE.copy()


# ---- S8 mandatory test functions ----

def test_rekor_verify_valid(valid_dsse_envelope, valid_rekor_entry):
    """S8: A DSSE envelope referencing a valid Rekor entry verifies as True."""
    result = verify_rekor_inclusion(valid_dsse_envelope, valid_rekor_entry)
    assert result is True


def test_rekor_verify_mismatch(valid_dsse_envelope):
    """S8: A DSSE envelope referencing a mismatched Rekor entry returns False."""
    bad_entry = {
        "uuid": "deadbeef-0000-0000-0000-000000000000",
        "integratedTime": "not-a-time",
        "logIndex": -1,
    }
    result = verify_rekor_inclusion(valid_dsse_envelope, bad_entry)
    assert result is False


def test_rekor_inclusion_proof_format(valid_rekor_entry):
    """S8: A valid Rekor entry carries uuid, integratedTime and logIndex."""
    entry = valid_rekor_entry
    assert set(["uuid", "integratedTime", "logIndex"]).issubset(entry.keys())
    # format-check variant: a sound entry with no envelope to anchor is unverified
    assert verify_rekor_inclusion({}, entry) is False


# ---- Negative / edge cases: bool contract (False, never an exception) ----

def test_rekor_entry_missing_uuid(valid_dsse_envelope):
    """S8: Rekor entry missing uuid field fails verification."""
    entry = {"integratedTime": MOCK_INTEGRATED_TIME, "logIndex": 1}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_entry_missing_integrated_time(valid_dsse_envelope):
    """S8: Rekor entry missing integratedTime field fails verification."""
    entry = {"uuid": "x", "logIndex": 1}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_entry_missing_log_index(valid_dsse_envelope):
    """S8: Rekor entry missing logIndex field fails verification."""
    entry = {"uuid": "x", "integratedTime": MOCK_INTEGRATED_TIME}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_empty_envelope_fails(valid_rekor_entry):
    """S8: An envelope with no payloadType/signatures fails verification."""
    assert verify_rekor_inclusion({}, valid_rekor_entry) is False


def test_rekor_signature_field_empty(valid_rekor_entry):
    """S8: Empty signature field fails verification."""
    envelope = {"payloadType": "x", "signatures": [{"sig": ""}]}
    assert verify_rekor_inclusion(envelope, valid_rekor_entry) is False


def test_rekor_empty_signature_list_fails(valid_rekor_entry):
    """S8: An empty signatures list fails verification."""
    envelope = {"payloadType": "x", "signatures": []}
    assert verify_rekor_inclusion(envelope, valid_rekor_entry) is False


def test_rekor_negative_log_index(valid_dsse_envelope):
    """S8: Negative logIndex returns False (not a valid inclusion)."""
    entry = {"uuid": "x", "integratedTime": MOCK_INTEGRATED_TIME, "logIndex": -5}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_zero_log_index(valid_dsse_envelope):
    """S8: logIndex = 0 is structurally present but not a valid inclusion proof."""
    entry = {"uuid": "x", "integratedTime": MOCK_INTEGRATED_TIME, "logIndex": 0}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_non_integer_log_index_fails(valid_dsse_envelope):
    """S8: A non-integer logIndex fails verification."""
    entry = {"uuid": "x", "integratedTime": MOCK_INTEGRATED_TIME, "logIndex": "1001"}
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is False


def test_rekor_utf8_integrated_time(valid_dsse_envelope):
    """S8: integratedTime as ISO 8601 with UTC offset accepted."""
    entry = {
        "uuid": "x",
        "integratedTime": "2026-12-03T10:00:00+00:00",
        "logIndex": 1,
    }
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is True


def test_rekor_integrated_time_with_z_suffix(valid_dsse_envelope):
    """S8: integratedTime using the 'Z' suffix accepted."""
    entry = {
        "uuid": "x",
        "integratedTime": "2026-12-03T10:00:00Z",
        "logIndex": 1,
    }
    assert verify_rekor_inclusion(valid_dsse_envelope, entry) is True


def test_rekor_multiple_signatures_accepted(valid_rekor_entry):
    """S8: An envelope carrying several signatures still verifies."""
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [{"sig": "aaa"}, {"sig": "bbb"}],
    }
    assert verify_rekor_inclusion(envelope, valid_rekor_entry) is True


# ---- Programming-error guards: non-dict arguments raise TypeError ----

def test_rekor_non_dict_envelope_raises(valid_rekor_entry):
    """S8: A non-dict envelope is a programming error and raises TypeError."""
    with pytest.raises(TypeError, match="envelope"):
        verify_rekor_inclusion(None, valid_rekor_entry)


def test_rekor_non_dict_entry_raises(valid_dsse_envelope):
    """S8: A non-dict Rekor entry is a programming error and raises TypeError."""
    with pytest.raises(TypeError, match="rekor_entry"):
        verify_rekor_inclusion(valid_dsse_envelope, "not-a-dict")
