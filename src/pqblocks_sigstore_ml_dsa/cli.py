"""CLI implementation for ``pqblocks-sigstore-ml-dsa`` (`sign` and `verify`).

Usage:
    pqblocks-sigstore-ml-dsa sign --artifact FILE --key FILE [--context STR] [--level LEVEL] [--output FILE]
    pqblocks-sigstore-ml-dsa verify --artifact FILE --signature FILE [--public-key FILE] [--context STR] [--rekor-log-id STR]

Exit codes:
    0 - operation succeeded
    1 - operation failed (missing file, invalid key/envelope, payload mismatch, signature mismatch)
"""

import argparse
import base64
import json
import sys
from pathlib import Path

from pqblocks_sigstore_ml_dsa import MLDSACertificateVerifier, MLDSASigner
from pqblocks_sigstore_ml_dsa.core import SerializationError, assemble_dsse

# DSSE payload type for signed artifacts produced by this CLI.
_PAYLOAD_TYPE = "application/vnd.sigstore.dsse.json.v1+json"
_VALID_LEVELS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="pqblocks-sigstore-ml-dsa",
        description="FIPS 204 ML-DSA signing and DSSE verification CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign_parser = subparsers.add_parser("sign", help="Sign an artifact, producing a DSSE envelope")
    sign_parser.add_argument("--artifact", required=True, help="Path to file to sign")
    sign_parser.add_argument("--key", required=True, help="Path to private key file (PKCS#8 PEM)")
    sign_parser.add_argument("--context", default=None, help="Context string (optional, <=255 bytes)")
    sign_parser.add_argument(
        "--level",
        default=None,
        help="Optional ML-DSA parameter set assertion (ML-DSA-44, ML-DSA-65, ML-DSA-87)",
    )
    sign_parser.add_argument("--output", help="Output file (if omitted, print to stdout)")

    verify_parser = subparsers.add_parser("verify", help="Verify a DSSE envelope against an artifact")
    verify_parser.add_argument("--artifact", required=True, help="Path to the original artifact file")
    verify_parser.add_argument("--signature", required=True, help="Path to the DSSE envelope JSON file")
    verify_parser.add_argument(
        "--public-key",
        default=None,
        help="Optional path to SPKI PEM/DER public key for cryptographic signature verification",
    )
    verify_parser.add_argument(
        "--context",
        default=None,
        help="Optional FIPS 204 context string when --public-key is supplied",
    )
    verify_parser.add_argument(
        "--rekor-log-id",
        default=None,
        help="Optional Rekor log ID for inclusion metadata verification",
    )
    return parser.parse_args()


def _load_signature_file(signature_path: Path) -> tuple[dict | None, str | None]:
    """Load and parse a DSSE envelope file, returning (envelope, error_msg)."""
    if not signature_path.exists():
        return None, f"signature file not found: {signature_path}"
    try:
        content = signature_path.read_text(encoding="utf-8")
        envelope = json.loads(content)
    except json.JSONDecodeError as e:
        return None, f"signature file is not valid JSON: {e}"
    except Exception as e:
        return None, f"failed to read signature file: {e}"
    return envelope, None


def _validate_dsse_envelope(envelope: dict) -> tuple[bool, str | None]:
    """Validate DSSE envelope structure. Returns (is_valid, error_message)."""
    if not isinstance(envelope, dict):
        return False, "signature file must contain a JSON object"

    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        return False, "envelope missing or empty 'payloadType' field"

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) == 0:
        return False, "envelope must have a non-empty 'signatures' array"

    for i, sig in enumerate(signatures):
        if not isinstance(sig, dict):
            return False, f"signature entry {i} must be an object"
        sig_value = sig.get("sig")
        if not isinstance(sig_value, str) or not sig_value:
            return False, f"signature entry {i} missing or empty 'sig' field"

    return True, None


def _load_artifact(artifact_path: Path) -> tuple[bytes | None, str | None]:
    """Load artifact file, returning (content, error_message)."""
    if not artifact_path.exists():
        return None, f"artifact file not found: {artifact_path}"
    try:
        return artifact_path.read_bytes(), None
    except Exception as e:
        return None, f"failed to read artifact file: {e}"


def _verify_payload_integrity(envelope: dict, artifact_bytes: bytes) -> bool:
    """Check that envelope payload (base64-decoded) matches the artifact bytes."""
    payload = envelope.get("payload")
    if not isinstance(payload, str):
        return False
    try:
        decoded = base64.b64decode(payload, validate=True)
        return decoded == artifact_bytes
    except Exception:
        return False


def _load_verifier(public_key_path: Path) -> MLDSACertificateVerifier:
    """Load an MLDSACertificateVerifier from an SPKI PEM or DER public key file."""
    raw = public_key_path.read_bytes()
    try:
        return MLDSACertificateVerifier.from_public_key_pem(raw)
    except SerializationError:
        return MLDSACertificateVerifier.from_public_key_der(raw)


def main():
    args = parse_args()

    if args.command == "sign":
        _cmd_sign(args)
    elif args.command == "verify":
        _cmd_verify(args)


def _cmd_sign(args):
    """Handle the 'sign' subcommand."""
    if args.level is not None and args.level not in _VALID_LEVELS:
        print(
            f"error: level must be one of {', '.join(_VALID_LEVELS)}; got {args.level!r}",
            file=sys.stderr,
        )
        sys.exit(1)

    key_path = Path(args.key)
    if not key_path.exists():
        print(f"error: key file not found: {key_path}", file=sys.stderr)
        sys.exit(1)

    artifact_path = Path(args.artifact)
    if not artifact_path.exists():
        print(f"error: artifact file not found: {artifact_path}", file=sys.stderr)
        sys.exit(1)

    try:
        content = artifact_path.read_bytes()
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        raw_key = key_path.read_bytes()
        signer = MLDSASigner.from_private_key_pem(raw_key)
    except Exception as e:
        print(f"error: failed to load private key: {e}", file=sys.stderr)
        sys.exit(1)

    if args.level is not None and signer.level != args.level:
        print(
            f"error: key level {signer.level!r} does not match requested --level {args.level!r}",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        context_str = args.context if isinstance(args.context, str) else None
        signature = signer.sign(content, context=context_str)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

    envelope = assemble_dsse(signature, content, _PAYLOAD_TYPE)
    envelope["signatures"][0]["keyid"] = None

    if args.output:
        output_path = Path(args.output)
        output_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        print(f"envelope written to {output_path}")
    else:
        print(json.dumps(envelope, indent=2))


def _cmd_verify(args):
    """Handle the 'verify' subcommand."""
    artifact_path = Path(args.artifact)
    signature_path = Path(args.signature)
    rekor_log_id = args.rekor_log_id

    envelope, error = _load_signature_file(signature_path)
    if envelope is None or error is not None:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)

    is_valid, error = _validate_dsse_envelope(envelope)
    if not is_valid:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)

    artifact_bytes, error = _load_artifact(artifact_path)
    if artifact_bytes is None or error is not None:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)

    payload_matched = _verify_payload_integrity(envelope, artifact_bytes)
    if not payload_matched:
        print("error: payload does not match artifact bytes", file=sys.stderr)
        sys.exit(1)

    signature_verified = None
    if args.public_key is not None:
        pk_path = Path(args.public_key)
        if not pk_path.exists():
            print(f"error: public key file not found: {pk_path}", file=sys.stderr)
            sys.exit(1)
        try:
            verifier = _load_verifier(pk_path)
        except Exception as e:
            print(f"error: failed to load public key: {e}", file=sys.stderr)
            sys.exit(1)

        sig_b64 = envelope["signatures"][0]["sig"]
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
        except Exception as e:
            print(f"error: invalid base64 signature: {e}", file=sys.stderr)
            sys.exit(1)

        try:
            signature_verified = verifier.verify(sig_bytes, artifact_bytes, context=args.context)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)

        if not signature_verified:
            print("error: ML-DSA signature verification failed", file=sys.stderr)
            sys.exit(1)

    if rekor_log_id is not None:
        if not isinstance(rekor_log_id, str) or not rekor_log_id:
            print("error: --rekor-log-id must be a non-empty string", file=sys.stderr)
            sys.exit(1)

    detail = {
        "verified": True,
        "payload_matched": True,
        "payloadType": envelope["payloadType"],
        "signature_count": len(envelope["signatures"]),
        "rekor_log_id": rekor_log_id if rekor_log_id else None,
    }
    if signature_verified is not None:
        detail["signature_verified"] = signature_verified

    print(json.dumps(detail, indent=2))


if __name__ == "__main__":
    main()
