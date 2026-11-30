# CSC 154 - DNS Security Simulation

A small Python client/server project that demonstrates the main security ideas behind DNSSEC: signed DNS data, trusted keys, integrity, freshness, and rejection of modified answers. This is a **simulation**, not a real DNSSEC resolver. It uses JSON over a localhost TCP connection and does not change system DNS settings.

## Requirements

- Python 3.10 or newer (tested with Python 3.12)
- `cryptography` (see `requirements.txt`)
- WSL Ubuntu, Linux, or another Python environment

## Quick start (WSL Ubuntu)

From the project folder, run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python setup_keys.py
python security_tests.py
```

Open **Terminal 1** and start the server:

```bash
cd ~/CSC154-DNS-Security
source .venv/bin/activate
python -u server.py
```

Keep Terminal 1 open. In **Terminal 2**, run:

```bash
cd ~/CSC154-DNS-Security
source .venv/bin/activate
python client.py www.example.com
python client.py mail.example.com
python client.py unknown.example.com
python client.py www.example.com AAAA
```

The first two should display `[ACCEPTED]`. The last two should display `[REJECTED]` and exit with status 1 (expected). Stop the server with `Ctrl+C`.

**If `python3 -m venv .venv` fails:** install `python3-venv` using `sudo apt install python3-venv`. If `unzip` is missing, run `sudo apt install unzip`.

## Files

| File | Purpose |
| --- | --- |
| `setup_keys.py` | Generates or loads RSA-2048 signing keys and writes a local trust anchor |
| `crypto_utils.py` | Canonical JSON encoding, RSA-PSS/SHA-256 signatures, key fingerprints |
| `server.py` | TCP server that signs DNS A records and sends error responses |
| `client.py` | Queries the server and only prints trusted IP addresses |
| `validation.py` | Performs identity, signature, request, and validity checks |
| `records.json` | Two sample authoritative A records |
| `security_tests.py` | 18 deterministic local positive/negative checks |
| `requirements.txt` | Python dependency |
| `.gitignore` | Keeps private files and virtual environment out of Git |


## How it works

The client sends a JSON DNS query with the requested name, record type, random transaction ID, and random nonce. The server finds the A record, adds a TTL and validity dates, and signs a deterministic JSON representation with RSA-PSS and SHA-256. The client checks its **locally pinned** public-key fingerprint, the key ID, the original question, transaction ID and nonce, signature, validity interval, and IPv4 address. It only prints `[ACCEPTED]` after every check succeeds.

The signature covers: `type`, `status`, `transaction_id`, `nonce`, `name`, `record_type`, `address`, `ttl`, `key_id`, `issued_at`, and `expires_at`. These fields are sorted consistently in JSON before signing. The `signature` field is stored separately and is not included in its own signed data.

The private key is generated locally and is never included in a network reply. Unknown names and unsupported record types produce an error, not an invented answer. Error responses are unsigned but are **never accepted as DNS answers**.

## Security checks

Run:

```bash
python security_tests.py
```

There are 18 tests, including a valid signed response, modified address/name/type/TTL/status, corrupted signature, substituted key, expired or future-dated response, replayed transaction ID, mismatched nonce or question, malformed IP address, and an untrusted local fingerprint. Expected final line:

```text
RESULT: 18 security checks passed
```

The tests are local simulations using the validation code. They do **not** attack real DNS systems or send malformed packets onto an external network. They do not require the server to be running.

## Key handling

`setup_keys.py` creates `server_private.pem`, `server_public.pem`, and `trust_anchor.txt` on your own machine. The public key and trust anchor are copied locally during setup for this classroom simulation. A real deployment must distribute the trust anchor through an authenticated channel; a new server should not be trusted just because it supplies a public key.

The private key is written without a passphrase for easy local demonstration, with file permission `600` on Linux. **Do not upload `server_private.pem` or passwords to GitHub or include them in the submission ZIP.** The packaged ZIP does not contain key material, virtual environments, caches, or logs.

To inspect which files are ignored by Git, see `.gitignore`. If publishing through the GitHub website, select only the source code, README, configuration, and requirements files. Do not upload `.venv/`, `server_private.pem`, `server_public.pem`, or `trust_anchor.txt`.

## Limitations

- Simulates DNSSEC's signing and trust model rather than implementing real DNSSEC wire-format records, DNSKEY/DS chains, or recursive resolution.
- Runs on localhost TCP, not port 53, and does not protect the transport with TLS. It provides signed-data integrity/authentication, **not confidentiality**.
- The client creates a fresh transaction ID and nonce per query. Reusing a recorded reply for a different query is rejected; the demo does not persist an anti-replay database across client process restarts.
- The server is intentionally single-threaded for this small assignment, and only serves predefined A records.
- Local key setup is appropriate for the classroom demo, not a production trust-anchor enrollment workflow.
