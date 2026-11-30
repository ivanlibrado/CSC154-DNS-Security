"""Create the localhost signing identity and its trusted fingerprint."""

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from crypto_utils import generate_keys, load_private_key, load_public_key, public_key_bytes, public_key_fingerprint

PRIVATE = Path("server_private.pem")
PUBLIC = Path("server_public.pem")
ANCHOR = Path("trust_anchor.txt")


def main():
    os.umask(0o077)
    if PRIVATE.exists() != PUBLIC.exists():
        raise SystemExit("[ERROR] One key file is missing. Restore the matching key pair.")

    if not PRIVATE.exists():
        private, public = generate_keys()
        PRIVATE.write_bytes(private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        PUBLIC.write_bytes(public_key_bytes(public))
        print("[SETUP] Created a new RSA-2048 key pair")
    else:
        private = load_private_key(PRIVATE)
        public = load_public_key(PUBLIC)
        if public_key_bytes(private.public_key()) != public_key_bytes(public):
            raise SystemExit("[ERROR] The private and public keys do not match")
        print("[SETUP] Reusing the existing RSA key pair")

    PRIVATE.chmod(0o600)
    fingerprint = public_key_fingerprint(public)
    if ANCHOR.exists():
        if ANCHOR.read_text().strip() != fingerprint:
            raise SystemExit("[ERROR] Trust anchor does not match the server. Check the files.")
    else:
        # Enrollment is done locally, not from an untrusted DNS response.
        ANCHOR.write_text(fingerprint + "\n")
        ANCHOR.chmod(0o600)
        print("[SETUP] Saved local trust anchor")

    print("[SETUP] SHA-256 fingerprint:", fingerprint)
    print("[SETUP] Private key stays on this computer")


if __name__ == "__main__":
    main()
