from pqblocks_sigstore_ml_dsa import MLDSASigner

signer = MLDSASigner.generate(level="ML-DSA-65")
payload = b"hello sigstore pq artifact"
signature = signer.sign(payload, context="sigstore-bundle-v1")
verifier = signer.public_key()
assert verifier.verify(signature, payload, context="sigstore-bundle-v1") is True
assert verifier.verify(signature, payload, context="wrong-context") is False
print(f"Quickstart ML-DSA-65 OK: sig_bytes={len(signature)}")
