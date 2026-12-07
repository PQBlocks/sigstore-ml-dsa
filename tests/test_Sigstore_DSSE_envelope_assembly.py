"""Tests for Sigstore DSSE envelope assembly and PAE encoding."""

import base64
import json

import pytest

from pqblocks_sigstore_ml_dsa.core import (
    DSSEEnvelopeError,
    MLDSASigner,
    assemble_dsse,
    dsse_pae,
)

ML_DSA_65_SIG_SIZE = 3309  # FIPS 204 Table 2


def generate_signer():
    """Helper: generate an ML-DSA-65 signer for testing."""
    return MLDSASigner.generate("ML-DSA-65")


def create_payload():
    """Helper: representative in-toto statement payload bytes."""
    return b'{"_type": "https://in-toto.io/Statement/v1", "subject": []}'


class TestDSSEEnvelopeAssembly:
    """Tests for Sigstore DSSE envelope assembly."""

    def setup_method(self):
        self.signer = generate_signer()
        self.payload = create_payload()
        self.payload_type = "application/vnd.in-toto+json"
        self.pae = dsse_pae(self.payload_type, self.payload)
        self.signature = self.signer.sign(self.pae)

    def test_dsse_payload_integrity(self):
        """Envelope payload field must decode (base64) to exactly the input payload bytes."""
        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        assert isinstance(envelope, dict)
        assert "payload" in envelope
        decoded = base64.b64decode(envelope["payload"])
        assert decoded == self.payload, "payload integrity violated"

    def test_dsse_signature_field(self):
        """Envelope signatures[0].sig must decode (base64) to exactly the input signature bytes."""
        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        assert "signatures" in envelope
        assert isinstance(envelope["signatures"], list)
        assert len(envelope["signatures"]) == 1, "DSSE envelope must carry exactly one signature"
        sig_entry = envelope["signatures"][0]
        assert "sig" in sig_entry
        decoded_sig = base64.b64decode(sig_entry["sig"])
        assert decoded_sig == self.signature, "signature field mismatch"
        assert len(decoded_sig) == ML_DSA_65_SIG_SIZE, "ML-DSA-65 signature must be 3309 bytes"

    def test_dsse_payload_type(self):
        """Envelope payloadType field must match the input payload type exactly."""
        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        assert envelope["payloadType"] == self.payload_type

    def test_dsse_envelope_is_rekor_ready_json(self):
        """Envelope dict must serialize to JSON and round-trip."""
        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        blob = json.dumps(envelope)
        parsed = json.loads(blob)
        assert parsed["payloadType"] == self.payload_type
        assert base64.b64decode(parsed["payload"]) == self.payload
        assert base64.b64decode(parsed["signatures"][0]["sig"]) == self.signature

    def test_dsse_envelope_parses_under_sigstore_models(self):
        """Interop: sigstore_models' strict parser (extra=forbid, strict=True) must accept it."""
        pytest.importorskip("sigstore_models")
        from sigstore_models import intoto

        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        blob = json.dumps(envelope)
        parsed = intoto.Envelope.from_json(blob)
        assert parsed.payload_type == self.payload_type
        assert parsed.payload == self.payload
        assert len(parsed.signatures) == 1
        assert parsed.signatures[0].sig == self.signature

    def test_dsse_signature_verifies_over_pae(self):
        """The signature carried in the envelope must verify against the PAE bytes."""
        envelope = assemble_dsse(self.signature, self.payload, self.payload_type)
        verifier = self.signer.public_key()
        decoded_sig = base64.b64decode(envelope["signatures"][0]["sig"])
        assert verifier.verify(decoded_sig, self.pae), "signature over PAE must verify"

    def test_dsse_rejects_non_bytes_payload(self):
        with pytest.raises(DSSEEnvelopeError):
            assemble_dsse(self.signature, "not-bytes", self.payload_type)  # type: ignore[arg-type]

    def test_dsse_rejects_non_bytes_signature(self):
        with pytest.raises(DSSEEnvelopeError):
            assemble_dsse("not-bytes", self.payload, self.payload_type)  # type: ignore[arg-type]

    def test_dsse_rejects_non_str_payload_type(self):
        with pytest.raises(DSSEEnvelopeError):
            assemble_dsse(self.signature, self.payload, b"application/vnd.in-toto+json")  # type: ignore[arg-type]

    def test_dsse_rejects_empty_signature(self):
        with pytest.raises(DSSEEnvelopeError):
            assemble_dsse(b"", self.payload, self.payload_type)

    def test_dsse_rejects_empty_payload_type(self):
        with pytest.raises(DSSEEnvelopeError):
            assemble_dsse(self.signature, self.payload, "")
