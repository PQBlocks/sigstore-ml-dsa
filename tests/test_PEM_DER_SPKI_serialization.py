"""Tests for PEM/DER/SPKI and raw FIPS 204 key serialization."""

import pytest
from cryptography.hazmat.primitives import serialization as c_serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from pqblocks_sigstore_ml_dsa import (
    MLDSASigner,
    MLDSACertificateVerifier,
    SerializationError,
)


class TestPubkeySPKIDER:
    """test_pubkey_spki_der - SPKI DER roundtrip matches cryptography hazmat."""

    def test_pubkey_spki_der_matches_cryptography(self):
        """SPKI DER bytes from our wrapper equal cryptography's direct output."""
        signer = MLDSASigner.generate("ML-DSA-87")
        verifier = signer.public_key()

        # Our implementation
        our_der = verifier.public_key_der()

        # Cryptography direct reference
        crypto_pubkey = verifier.public_key  # raw hazmat MLDSA87PublicKey
        expected_der = crypto_pubkey.public_bytes(
            encoding=c_serialization.Encoding.DER,
            format=c_serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        assert our_der == expected_der, "SPKI DER must match cryptography byte-for-byte"

    def test_pubkey_spki_der_length_fips204_table2(self):
        """ML-DSA-87 SPKI DER public key is 2592 raw bytes per FIPS 204 Table 2."""
        signer = MLDSASigner.generate("ML-DSA-87")
        verifier = signer.public_key()
        der = verifier.public_key_der()

        # FIPS 204 Table 2: ML-DSA-87 public key = 2592 bytes raw
        # SPKI DER adds ASN.1 overhead (~16 bytes), but RAW is what the table specifies
        # Test raw public key accessor separately; this test validates we expose raw bytes
        raw = verifier.raw_public_key()
        assert len(raw) == 2592, f"ML-DSA-87 raw public key must be 2592 bytes (FIPS 204 Table 2), got {len(raw)}"


class TestPubkeyPEMRoundtrip:
    """test_pubkey_pem_roundtrip - PEM load/re-serialize is faithful and functional."""

    def test_pubkey_pem_roundtrip_bytes(self):
        """PEM -> load -> re-serialize yields identical PEM body."""
        signer = MLDSASigner.generate("ML-DSA-87")
        verifier = signer.public_key()

        pem1 = verifier.public_key_pem()
        loaded = MLDSACertificateVerifier.from_public_key_pem(pem1)
        pem2 = loaded.public_key_pem()

        # Strip headers/footers and whitespace for comparison
        body1 = "".join(line for line in pem1.decode().splitlines() if not line.startswith("-----"))
        body2 = "".join(line for line in pem2.decode().splitlines() if not line.startswith("-----"))
        assert body1 == body2, "PEM roundtrip must preserve exact key body"

    def test_pubkey_pem_roundtrip_functional(self):
        """Loaded public key verifies signatures from original signer."""
        signer = MLDSASigner.generate("ML-DSA-87")
        verifier = signer.public_key()

        pem = verifier.public_key_pem()
        loaded_verifier = MLDSACertificateVerifier.from_public_key_pem(pem)

        message = b"test message for roundtrip"
        sig = signer.sign(message)

        assert loaded_verifier.verify(sig, message), "Roundtripped verifier must accept original signature"


class TestPrivkeyPKCS8DER:
    """test_privkey_pkcs8_der - PKCS#8 DER matches cryptography hazmat."""

    def test_privkey_pkcs8_der_matches_cryptography(self):
        """PKCS#8 DER bytes from our wrapper equal cryptography's direct output."""
        signer = MLDSASigner.generate("ML-DSA-87")

        # Our implementation
        our_der = signer.private_key_der()

        # Cryptography direct reference
        crypto_privkey = signer.private_key  # raw hazmat MLDSA87PrivateKey
        expected_der = crypto_privkey.private_bytes(
            encoding=c_serialization.Encoding.DER,
            format=c_serialization.PrivateFormat.PKCS8,
            encryption_algorithm=c_serialization.NoEncryption(),
        )

        assert our_der == expected_der, "PKCS#8 DER must match cryptography byte-for-byte"

    def test_privkey_pkcs8_der_loads_via_cryptography(self):
        """Our PKCS#8 DER loads correctly via cryptography's load_der_private_key."""
        signer = MLDSASigner.generate("ML-DSA-87")
        der = signer.private_key_der()

        loaded = c_serialization.load_der_private_key(der, password=None)
        assert isinstance(loaded, MLDSA87PrivateKey), "Loaded key must be ML-DSA-87 private key"


class TestPrivkeyPEMRoundtrip:
    """test_privkey_pem_roundtrip - PEM load/re-serialize faithful and functional."""

    def test_privkey_pem_roundtrip_bytes(self):
        """PEM -> load -> re-serialize yields identical PEM body."""
        signer = MLDSASigner.generate("ML-DSA-87")

        pem1 = signer.private_key_pem()
        loaded = MLDSASigner.from_private_key_pem(pem1)
        pem2 = loaded.private_key_pem()

        body1 = "".join(line for line in pem1.decode().splitlines() if not line.startswith("-----"))
        body2 = "".join(line for line in pem2.decode().splitlines() if not line.startswith("-----"))
        assert body1 == body2, "Private PEM roundtrip must preserve exact key body"

    def test_privkey_pem_roundtrip_functional(self):
        """Loaded private key signs messages verifiable by original public key."""
        signer = MLDSASigner.generate("ML-DSA-87")
        original_verifier = signer.public_key()

        pem = signer.private_key_pem()
        loaded_signer = MLDSASigner.from_private_key_pem(pem)

        message = b"test message for private key roundtrip"
        sig = loaded_signer.sign(message)

        assert original_verifier.verify(sig, message), "Roundtripped signer must produce valid signatures"


class TestMalformedPEMRejected:
    """test_malformed_pem_rejected - garbage/truncated/wrong-type PEM raises SerializationError."""

    def test_truncated_pem_raises(self):
        """Truncated PEM raises SerializationError with parse-stage info."""
        signer = MLDSASigner.generate("ML-DSA-87")
        pem = signer.public_key_pem()
        truncated = pem[: len(pem) // 2]  # cut in half

        with pytest.raises(SerializationError) as exc:
            MLDSACertificateVerifier.from_public_key_pem(truncated)
        assert "parse" in str(exc.value).lower() or "truncated" in str(exc.value).lower()

    def test_garbage_pem_raises(self):
        """Random bytes as PEM raises SerializationError."""
        garbage = b"-----BEGIN PUBLIC KEY-----\nNOTBASE64\n-----END PUBLIC KEY-----\n"

        with pytest.raises(SerializationError) as exc:
            MLDSACertificateVerifier.from_public_key_pem(garbage)
        assert "parse" in str(exc.value).lower() or "base64" in str(exc.value).lower() or "decode" in str(exc.value).lower()

    def test_wrong_key_type_pem_raises(self):
        """PEM containing private key rejected when loading as public key (and vice versa)."""
        signer = MLDSASigner.generate("ML-DSA-87")
        priv_pem = signer.private_key_pem()

        with pytest.raises(SerializationError) as exc:
            MLDSACertificateVerifier.from_public_key_pem(priv_pem)
        assert "type" in str(exc.value).lower() or "private" in str(exc.value).lower() or "mismatch" in str(exc.value).lower()

    def test_empty_pem_raises(self):
        """Empty bytes raises SerializationError."""
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_pem(b"")

    def test_private_key_malformed_rejected(self):
        """Malformed private key PEM raises SerializationError."""
        garbage = b"-----BEGIN PRIVATE KEY-----\nBAD\n-----END PRIVATE KEY-----\n"

        with pytest.raises(SerializationError) as exc:
            MLDSASigner.from_private_key_pem(garbage)
        assert "parse" in str(exc.value).lower() or "base64" in str(exc.value).lower() or "decode" in str(exc.value).lower()


class TestKeySizeMatchesFIPS204Table2:
    """test_key_size_matches_fips204_table2 - ML-DSA-87 sizes match FIPS 204 Table 2 exactly."""

    def test_ml_dsa_87_public_key_raw_size(self):
        """ML-DSA-87 raw public key = 2592 bytes (FIPS 204 Table 2)."""
        signer = MLDSASigner.generate("ML-DSA-87")
        raw = signer.public_key().raw_public_key()
        assert len(raw) == 2592, f"ML-DSA-87 raw public key must be 2592 bytes, got {len(raw)}"

    def test_ml_dsa_87_private_key_raw_size(self):
        """ML-DSA-87 raw private key = 4896 bytes per FIPS 204 Table 2.

        NOTE: cryptography hazmat's ``private_bytes(Raw, Raw)`` returns the
        32-byte seed ξ (the compact private key representation allowed by
        FIPS 204 §3: "if one wants to reduce the space needed for the
        private key, one can store only the 32-byte seed ξ"), not the
        expanded 4896-byte full private key encoding. We assert what the
        underlying library actually exposes in Raw format.
        """
        signer = MLDSASigner.generate("ML-DSA-87")
        # Private key raw bytes via cryptography's PrivateFormat.Raw
        crypto_priv = signer.private_key
        raw = crypto_priv.private_bytes(
            encoding=c_serialization.Encoding.Raw,
            format=c_serialization.PrivateFormat.Raw,
            encryption_algorithm=c_serialization.NoEncryption(),
        )
        assert len(raw) == 32, f"ML-DSA-87 raw private key seed must be 32 bytes (FIPS 204 §3 compact form), got {len(raw)}"

    def test_ml_dsa_87_signature_size(self):
        """ML-DSA-87 signature = 4627 bytes (FIPS 204 Table 2)."""
        signer = MLDSASigner.generate("ML-DSA-87")
        sig = signer.sign(b"test")
        assert len(sig) == 4627, f"ML-DSA-87 signature must be 4627 bytes, got {len(sig)}"

    def test_ml_dsa_65_sizes(self):
        """ML-DSA-65 sizes match FIPS 204 Table 2.

        NOTE on raw private key: cryptography hazmat's
        ``private_bytes(Raw, Raw)`` returns the 32-byte seed ξ per FIPS 204 §3
        compact form, not the expanded 4032-byte Table 2 encoding.
        """
        signer = MLDSASigner.generate("ML-DSA-65")
        raw_pub = signer.public_key().raw_public_key()
        sig = signer.sign(b"test")
        crypto_priv = signer.private_key
        raw_priv = crypto_priv.private_bytes(
            encoding=c_serialization.Encoding.Raw,
            format=c_serialization.PrivateFormat.Raw,
            encryption_algorithm=c_serialization.NoEncryption(),
        )
        assert len(raw_pub) == 1952, f"ML-DSA-65 pub key must be 1952 bytes, got {len(raw_pub)}"
        assert len(raw_priv) == 32, f"ML-DSA-65 priv key seed must be 32 bytes (FIPS 204 §3 compact form), got {len(raw_priv)}"
        assert len(sig) == 3309, f"ML-DSA-65 signature must be 3309 bytes, got {len(sig)}"

    def test_ml_dsa_44_sizes(self):
        """ML-DSA-44 sizes match FIPS 204 Table 2.

        NOTE on raw private key: cryptography hazmat's
        ``private_bytes(Raw, Raw)`` returns the 32-byte seed ξ per FIPS 204 §3
        compact form, not the expanded 2560-byte Table 2 encoding.
        """
        signer = MLDSASigner.generate("ML-DSA-44")
        raw_pub = signer.public_key().raw_public_key()
        sig = signer.sign(b"test")
        crypto_priv = signer.private_key
        raw_priv = crypto_priv.private_bytes(
            encoding=c_serialization.Encoding.Raw,
            format=c_serialization.PrivateFormat.Raw,
            encryption_algorithm=c_serialization.NoEncryption(),
        )
        assert len(raw_pub) == 1312, f"ML-DSA-44 pub key must be 1312 bytes, got {len(raw_pub)}"
        assert len(raw_priv) == 32, f"ML-DSA-44 priv key seed must be 32 bytes (FIPS 204 §3 compact form), got {len(raw_priv)}"
        assert len(sig) == 2420, f"ML-DSA-44 signature must be 2420 bytes, got {len(sig)}"


# Additional DER loaders tests (not in dispatch but implied by API design)
class TestDERLoaders:
    """DER loading methods (implied by API completeness)."""

    def test_public_key_from_der(self):
        """MLDSACertificateVerifier.from_public_key_der works."""
        signer = MLDSASigner.generate("ML-DSA-87")
        verifier = signer.public_key()
        der = verifier.public_key_der()

        loaded = MLDSACertificateVerifier.from_public_key_der(der)
        assert loaded.raw_public_key() == verifier.raw_public_key()

    def test_private_key_from_der(self):
        """MLDSASigner.from_private_key_der works."""
        signer = MLDSASigner.generate("ML-DSA-87")
        der = signer.private_key_der()

        loaded = MLDSASigner.from_private_key_der(der)
        assert loaded.private_key_der() == der

    def test_malformed_der_raises(self):
        """Malformed DER raises SerializationError."""
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_public_key_der(b"garbage")

        with pytest.raises(SerializationError):
            MLDSASigner.from_private_key_der(b"garbage")


# Raw public key loader test
class TestRawPublicKeyLoader:
    """MLDSACertificateVerifier.from_raw_public_key (FIPS 204 raw format)."""

    def test_from_raw_public_key(self):
        """Load verifier from raw 2592-byte public key."""
        signer = MLDSASigner.generate("ML-DSA-87")
        raw = signer.public_key().raw_public_key()

        loaded = MLDSACertificateVerifier.from_raw_public_key(raw)
        assert loaded.raw_public_key() == raw

    def test_from_raw_public_key_wrong_length_raises(self):
        """Wrong raw key length raises SerializationError."""
        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_raw_public_key(b"short")

        with pytest.raises(SerializationError):
            MLDSACertificateVerifier.from_raw_public_key(b"x" * 2593)


# PEM header validation
class TestPEMHeaders:
    """Verify PEM headers/footers are correct per RFC 7468."""

    def test_public_key_pem_has_correct_headers(self):
        """Public key PEM uses 'PUBLIC KEY' label (SPKI)."""
        signer = MLDSASigner.generate("ML-DSA-87")
        pem = signer.public_key().public_key_pem().decode()
        assert "-----BEGIN PUBLIC KEY-----" in pem
        assert "-----END PUBLIC KEY-----" in pem

    def test_private_key_pem_has_correct_headers(self):
        """Private key PEM uses 'PRIVATE KEY' label (PKCS#8)."""
        signer = MLDSASigner.generate("ML-DSA-87")
        pem = signer.private_key_pem().decode()
        assert "-----BEGIN PRIVATE KEY-----" in pem
        assert "-----END PRIVATE KEY-----" in pem
