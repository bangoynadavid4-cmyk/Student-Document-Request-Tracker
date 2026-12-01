# Module 14 - Secure Data Exchange and Encryption

Adds a protected exchange between the Week 13 tracker (sender) and a records-archive receiver. Fictional data only.

**What it does.** The sender reads `Released` requests from the tracker SQLite file, keeps only the fields the archive needs
(request id, document type, status, free-text details, a paid flag, and a keyed pseudonym of the student), encrypts them with
AES-256-GCM (the header is authenticated as AAD) and posts the envelope to `https://localhost:<port>/exchange`. The receiver checks
size, bearer token, header, freshness (120 s), key id, authentication tag, payload schema and a single-use message id before storing a minimal row.

## Run the verification from inside 1_System_Files (about 10 s, no network)
    python3 module14/verify_m14.py ../2_Evidence_Files/run1
    python3 module14/scan_secrets.py . ../2_Evidence_Files/secret-scan.txt
Requires Python 3.9+ and the `cryptography` package (`pip install cryptography`). The harness builds fictional tracker data with the real
`backend/server.py`, creates a throw-away CA/certificates and random keys in memory, and exits non-zero if any check fails.

## Run the pieces by hand
1. Copy `.env.example` to a file **outside the repository**, fill in your own random values, and export them as environment variables.
2. Create a local CA + server certificate for `localhost` (see `secure_exchange/certs.py`; lab use only).
3. `python3 -m module14.secure_exchange.receiver --cert server.crt --key server.key`
4. `python3 -m module14.secure_exchange.sender --db backend/tracker.sqlite --ca ca.crt --port 8443`
Both programs refuse to start (fail closed) when keys or the API token are missing or malformed.

## Files
- `secure_exchange/crypto.py` - seal/open, key loading, pseudonym, validation. `receiver.py`, `sender.py`, `certs.py`.
- `verify_m14.py`, `scan_secrets.py` - repeatable checks; `docs/make_diagram.py` redraws the diagram.
- `../2_Evidence_Files/` - report, diagram, `run1/`, `rerun/`, secret scans, source review, evidence index, Week 13 evidence.

## Known limits (prototype, not production-ready)
Keys are read from environment variables (no HSM/KMS); one shared API token; no rate limiting; loopback test certificates only;
the Flutter Web screens were not changed in this module; replay table is not pruned. See the Module 14 report for the residual-risk register.
