"""Query the DNS simulation and accept only verified answers."""

import json
import secrets
import socket
import sys
from pathlib import Path

from crypto_utils import load_public_key
from validation import DNSValidationError, validate_response

HOST = "127.0.0.1"
PORT = 53535
MAX_MESSAGE = 65536


def make_query(name, record_type):
    return {
        "type": "DNS_QUERY", "transaction_id": secrets.token_hex(8),
        "nonce": secrets.token_hex(16), "name": name, "record_type": record_type,
    }


def request(query):
    with socket.create_connection((HOST, PORT), timeout=5) as conn:
        conn.settimeout(5)
        with conn.makefile("rwb") as stream:
            stream.write((json.dumps(query) + "\n").encode("utf-8"))
            stream.flush()
            data = stream.readline(MAX_MESSAGE + 1)
    if not data or len(data) > MAX_MESSAGE:
        raise DNSValidationError("Missing or oversized response")
    return json.loads(data.decode("utf-8"))


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "www.example.com"
    kind = sys.argv[2] if len(sys.argv) > 2 else "A"
    print(f"[QUERY] {name} ({kind})")
    try:
        key = load_public_key("server_public.pem")
        anchor = Path("trust_anchor.txt").read_text().strip()
        query = make_query(name, kind)
        response = request(query)
        address = validate_response(response, query, key, anchor)
        print("[PASS] Trusted public key and key ID")
        print("[PASS] Valid RSA-SHA256 signature")
        print("[PASS] Matching transaction ID, nonce, and question")
        print("[PASS] Valid timestamps and IPv4 address")
        print(f"[ACCEPTED] {name} -> {address}")
    except (DNSValidationError, ValueError, OSError, KeyError, TypeError) as exc:
        print(f"[REJECTED] {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
