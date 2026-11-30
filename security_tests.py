"""Local validation tests; no external network or DNS changes."""

import copy
import time

from crypto_utils import generate_keys, public_key_fingerprint, sign_record
from validation import DNSValidationError, validate_response


def run_tests():
    private, public = generate_keys()
    wrong_private, wrong_public = generate_keys()
    anchor = public_key_fingerprint(public)
    now = int(time.time())
    query = {
        "type": "DNS_QUERY", "transaction_id": "query-001", "nonce": "nonce-001",
        "name": "www.example.com", "record_type": "A",
    }
    reply = {
        "type": "DNS_RESPONSE", "status": "SUCCESS", "transaction_id": query["transaction_id"],
        "nonce": query["nonce"], "name": query["name"], "record_type": query["record_type"],
        "address": "192.168.1.10", "ttl": 300, "key_id": anchor,
        "issued_at": now, "expires_at": now + 300,
    }
    reply["signature"] = sign_record(reply, private)
    count = 0

    def check(label, response, expected_pass, *, received_query=None, key=None, trust=None):
        nonlocal count
        try:
            address = validate_response(
                response, received_query or query, key or public,
                trust if trust is not None else anchor, now=now,
            )
            passed = True
            reason = address
        except DNSValidationError as exc:
            passed = False
            reason = str(exc)
        result = "PASS" if passed == expected_pass else "FAIL"
        print(f"[{result}] {label}: {reason}")
        if result != "PASS":
            raise AssertionError(label)
        count += 1

    check("Valid signed answer accepted", reply, True)

    for field, value in (
        ("address", "192.168.1.99"), ("name", "mail.example.com"),
        ("record_type", "AAAA"), ("ttl", 900), ("key_id", "bad-key"),
        ("expires_at", now + 900), ("status", "ERROR"), ("type", "FAKE_RESPONSE"),
    ):
        changed = copy.deepcopy(reply)
        changed[field] = value
        check("Tampered " + field + " rejected", changed, False)

    changed = copy.deepcopy(reply)
    changed["signature"] = "not-valid-base64!!"
    check("Corrupted signature rejected", changed, False)

    # A substituted key is different from the locally trusted key.
    changed = copy.deepcopy(reply)
    changed["key_id"] = public_key_fingerprint(wrong_public)
    changed["signature"] = sign_record(changed, wrong_private)
    check("Key substitution rejected", changed, False, key=wrong_public)

    changed = copy.deepcopy(reply)
    changed["issued_at"] = now - 400
    changed["expires_at"] = now - 100
    changed["signature"] = sign_record(changed, private)
    check("Expired signed answer rejected", changed, False)

    changed = copy.deepcopy(reply)
    changed["issued_at"] = now + 60
    changed["expires_at"] = now + 360
    changed["signature"] = sign_record(changed, private)
    check("Future signed answer rejected", changed, False)

    new_query = dict(query, transaction_id="query-002", nonce="nonce-002")
    check("Replay with old ID and nonce rejected", reply, False, received_query=new_query)
    new_query = dict(query, nonce="nonce-002")
    check("Mismatched nonce rejected", reply, False, received_query=new_query)
    new_query = dict(query, name="mail.example.com")
    check("Mismatched question rejected", reply, False, received_query=new_query)

    changed = copy.deepcopy(reply)
    changed["address"] = "not-an-ip"
    changed["signature"] = sign_record(changed, private)
    check("Signed invalid IP rejected", changed, False)

    check("Untrusted local fingerprint rejected", reply, False, trust="0" * 64)
    print(f"\nRESULT: {count} security checks passed")


if __name__ == "__main__":
    run_tests()
