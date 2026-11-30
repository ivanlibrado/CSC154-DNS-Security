"""Client checks for signed DNS answers."""

import ipaddress
import time

from crypto_utils import public_key_fingerprint, verify_signature


class DNSValidationError(ValueError):
    pass


def validate_response(response, query, public_key, trusted_fingerprint, now=None):
    if not isinstance(response, dict):
        raise DNSValidationError("Invalid response format")
    if response.get("status") != "SUCCESS":
        raise DNSValidationError("DNS error: " + str(response.get("message", "unsigned response")))
    if response.get("type") != "DNS_RESPONSE":
        raise DNSValidationError("Invalid response type")

    # Trust the locally saved fingerprint, never a new key from the reply.
    fingerprint = public_key_fingerprint(public_key)
    if fingerprint != trusted_fingerprint or response.get("key_id") != trusted_fingerprint:
        raise DNSValidationError("Untrusted public key or key identifier")

    # A reply must belong to the exact outstanding question.
    for field in ("transaction_id", "nonce", "name", "record_type"):
        if response.get(field) != query.get(field):
            raise DNSValidationError("Request mismatch: " + field)

    if not verify_signature(response, public_key):
        raise DNSValidationError("Invalid digital signature")

    issued, expires, ttl = (response.get(k) for k in ("issued_at", "expires_at", "ttl"))
    if any(type(v) is not int for v in (issued, expires, ttl)):
        raise DNSValidationError("Invalid validity fields")
    if ttl <= 0 or expires <= issued or expires - issued > ttl:
        raise DNSValidationError("Invalid validity period")
    current_time = int(time.time()) if now is None else now
    if issued > current_time or expires <= current_time:
        raise DNSValidationError("Expired or not-yet-valid response")

    try:
        return str(ipaddress.IPv4Address(response["address"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise DNSValidationError("Invalid IPv4 address") from exc
