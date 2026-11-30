"""Small authoritative DNS simulation over localhost TCP."""

import json
import socket
import time
from pathlib import Path

from crypto_utils import load_private_key, public_key_fingerprint, sign_record

HOST = "127.0.0.1"
PORT = 53535
MAX_MESSAGE = 65536
TTL = 300


def load_records():
    records = json.loads(Path("records.json").read_text())
    return {(item["name"], item["type"]): item["address"] for item in records}


def error(message, query=None):
    return {
        "type": "DNS_ERROR", "status": "ERROR", "message": message,
        "transaction_id": query.get("transaction_id") if isinstance(query, dict) else None,
    }


def process_query(query, private_key, records):
    if not isinstance(query, dict) or query.get("type") != "DNS_QUERY":
        return error("Invalid DNS query", query)
    required = ("transaction_id", "nonce", "name", "record_type")
    if any(not isinstance(query.get(field), str) or not query[field] or len(query[field]) > 255 for field in required):
        return error("Missing or invalid query fields", query)
    if query["record_type"] != "A":
        return error("Unsupported record type", query)

    address = records.get((query["name"], query["record_type"]))
    if address is None:
        return error("Unknown domain", query)

    now = int(time.time())
    reply = {
        "type": "DNS_RESPONSE", "status": "SUCCESS",
        "transaction_id": query["transaction_id"], "nonce": query["nonce"],
        "name": query["name"], "record_type": query["record_type"],
        "address": address, "ttl": TTL,
        "key_id": public_key_fingerprint(private_key.public_key()),
        "issued_at": now, "expires_at": now + TTL,
    }
    reply["signature"] = sign_record(reply, private_key)
    return reply


def main():
    private_key = load_private_key("server_private.pem")
    records = load_records()
    print(f"[SERVER] Listening on {HOST}:{PORT}", flush=True)
    print("[SERVER] Key ID:", public_key_fingerprint(private_key.public_key()), flush=True)
    print("[SERVER] Press Ctrl+C to stop", flush=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORT))
        listener.listen(5)
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                try:
                    with connection.makefile("rwb") as stream:
                        raw = stream.readline(MAX_MESSAGE + 1)
                        if not raw or len(raw) > MAX_MESSAGE:
                            print("[SERVER] Ignored empty or oversized request", flush=True)
                            continue
                        query = json.loads(raw)
                        response = process_query(query, private_key, records)
                        label = query.get("name", "invalid") if isinstance(query, dict) else "invalid"
                        print(f"[QUERY] {label} -> {response['status']}", flush=True)
                        stream.write((json.dumps(response) + "\n").encode("utf-8"))
                        stream.flush()
                except (OSError, ValueError, UnicodeError) as exc:
                    print(f"[SERVER] Invalid request: {exc}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, FileNotFoundError, ValueError) as exc:
        print(f"[SERVER ERROR] {exc}. Run python setup_keys.py first.")
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("\n[SERVER] Stopped")
