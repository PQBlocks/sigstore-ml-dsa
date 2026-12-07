"""Tests for RFC 9881 X.509 certificate envelope builder."""

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from pqblocks_sigstore_ml_dsa import (
    MLDSACertificateVerifier,
    MLDSASigner,
    SerializationError,
    build_certificate,
)

ML_DSA_OIDS = {
    "ML-DSA-44": x509.ObjectIdentifier("2.16.840.1.101.3.4.3.17"),
    "ML-DSA-65": x509.ObjectIdentifier("2.16.840.1.101.3.4.3.18"),
    "ML-DSA-87": x509.ObjectIdentifier("2.16.840.1.101.3.4.3.19"),
}


class TestX509EnvelopeBuilder:
    """Tests for RFC 9881 X.509 certificate envelope builder."""

    def setup_method(self):
        self.signer = MLDSASigner.generate("ML-DSA-65")
        self.verifier = self.signer.public_key()
        self.subject_dn = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PQBlocks"),
        ])
        self.extensions = [
            x509.BasicConstraints(ca=False, path_length=None),
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
        ]

    @pytest.mark.parametrize("level", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    def test_cert_spki_and_sig_oid(self, level: str):
        """Generated X.509 certificate embeds the RFC 9881 ML-DSA OID in SPKI and signatureAlgorithm."""
        signer = MLDSASigner.generate(level)
        cert = build_certificate(
            public_key=signer.public_key(),
            subject_dn=self.subject_dn,
            extensions=self.extensions,
            private_key=signer.private_key,
            level=level,
        )
        assert cert.signature_algorithm_oid == ML_DSA_OIDS[level]
        assert cert.public_key().public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
            format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw,
        ) == signer.raw_public_key()

    def test_cert_keyusage_ext(self):
        """KeyUsage extension is present and allows digital_signature without key_cert_sign."""
        cert = build_certificate(
            public_key=self.verifier,
            subject_dn=self.subject_dn,
            extensions=self.extensions,
            private_key=self.signer.private_key,
        )
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        assert key_usage.value.digital_signature is True
        assert key_usage.value.key_cert_sign is False

    @pytest.mark.parametrize("level", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    def test_cert_self_signed_verify(self, level: str):
        """Self-signed certificate signature verifies over tbs_certificate_bytes with no context."""
        signer = MLDSASigner.generate(level)
        cert = build_certificate(
            public_key=signer.public_key(),
            subject_dn=self.subject_dn,
            extensions=self.extensions,
            private_key=signer.private_key,
            level=level,
        )
        verifier = signer.public_key()
        assert verifier.verify(cert.signature, cert.tbs_certificate_bytes) is True
        assert verifier.verify(cert.signature, cert.tbs_certificate_bytes, context="wrong-ctx") is False

    def test_cert_mismatched_level_rejected(self):
        """Mismatched key/level inputs raise SerializationError."""
        other = MLDSASigner.generate("ML-DSA-44")
        with pytest.raises(SerializationError):
            build_certificate(
                public_key=other.public_key(),
                subject_dn=self.subject_dn,
                extensions=self.extensions,
                private_key=self.signer.private_key,
                level="ML-DSA-65",
            )

    def test_cert_malformed_rejected(self):
        """Invalid level, non-verifier public_key, or invalid private_key raises SerializationError."""
        with pytest.raises(SerializationError):
            build_certificate(
                public_key=self.verifier,
                subject_dn=self.subject_dn,
                extensions=self.extensions,
                private_key=self.signer.private_key,
                level="ML-DSA-99",
            )
        with pytest.raises(SerializationError):
            build_certificate(
                public_key=None,  # type: ignore[arg-type]
                subject_dn=self.subject_dn,
                extensions=self.extensions,
                private_key=self.signer.private_key,
            )
        with pytest.raises(SerializationError):
            build_certificate(
                public_key=self.verifier,
                subject_dn=self.subject_dn,
                extensions=self.extensions,
                private_key=None,
            )
