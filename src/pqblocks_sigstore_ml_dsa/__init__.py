"""pqblocks-sigstore-ml-dsa — FIPS 204 ML-DSA protocol glue for Sigstore verification.

Public API:
  MLDSASigner.generate(level)          -> MLDSASigner
  signer.private_key                   -> cryptography hazmat ML-DSA private key
  signer.public_key()                  -> MLDSACertificateVerifier
  verifier.verify(signature, data, context=None) -> bool
  assemble_dsse(signature, payload, payload_type) -> dict
  dsse_pae(payload_type, payload)      -> bytes
  build_certificate(...)               -> x509.Certificate
  verify_rekor_inclusion(envelope, rekor_entry)  -> bool

This library wraps ``cryptography.hazmat.primitives.asymmetric.mldsa``
(``cryptography >= 50.0.1``); it never re-implements ML-DSA mathematics.
"""

from .core import (
    MLDSASigner,
    MLDSACertificateVerifier,
    SerializationError,
    DSSEEnvelopeError,
    assemble_dsse,
    dsse_pae,
)
from .cert import build_certificate
from .rekor import verify_rekor_inclusion

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "MLDSASigner",
    "MLDSACertificateVerifier",
    "SerializationError",
    "DSSEEnvelopeError",
    "assemble_dsse",
    "dsse_pae",
    "build_certificate",
    "verify_rekor_inclusion",
]
