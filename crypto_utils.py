"""RSA signatures and deterministic DNS response encoding."""

import base64
import binascii
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# Every field here is protected by the signature.
SIGNED_FIELDS = (
    "type", "status", "transaction_id", "nonce", "name", "record_type",
    "address", "ttl", "key_id", "issued_at", "expires_at",
)


def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def public_key_bytes(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_fingerprint(public_key):
    data = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(data).hexdigest()


def canonical_record(response):
    # Sorting JSON keys keeps the signed data consistent.
    fields = {name: response[name] for name in SIGNED_FIELDS}
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_record(response, private_key):
    signature = private_key.sign(
        canonical_record(response),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("ascii")


def verify_signature(response, public_key):
    try:
        signature = base64.b64decode(response["signature"], validate=True)
        public_key.verify(
            signature, canonical_record(response),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError, binascii.Error):
        return False


def load_public_key(path):
    with open(path, "rb") as file:
        return serialization.load_pem_public_key(file.read())


def load_private_key(path):
    with open(path, "rb") as file:
        return serialization.load_pem_private_key(file.read(), password=None)
