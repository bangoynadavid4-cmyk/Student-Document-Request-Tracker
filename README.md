# Module 15 — Integration Testing and Security Hardening

This submission extends the supplied Week 13 tracker / Module 14 secure-exchange project.

## Run Module 15 checks
From `1_System_Files/`:
```bash
python3 module15_verify.py
python3 module14/verify_m14.py
python3 module14/scan_secrets.py . ../2_Evidence_Files/secret-scan.txt
```
The Module 15 verifier uses a temporary SQLite database, loopback HTTP server, fictional Student A/Staff accounts, and no production services or credentials.

## Hardening changes in `backend/server.py`
1. JSON responses now include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive Content-Security-Policy, and `Vary: Origin`.
2. POST requests must declare `Content-Type: application/json`; otherwise the API returns 415.
3. PUT, PATCH, and DELETE are routed to a controlled 405 response with `Allow: GET, POST, OPTIONS`.

## Evidence
See `../2_Evidence_Files/` for the traceability/results, Module 14 regression run, secret scan, defect register, and evidence index.

## Known limitations
- Duplicate request submissions are accepted: there is no idempotency key or unique client request token. This is recorded as an open defect, not represented as fixed.
- No login throttling/rate limiting is implemented.
- Existing password hashes use 310,000 PBKDF2-HMAC-SHA256 iterations; changing the count requires a versioned migration/re-hash strategy.
- The Flutter SDK is not installed in the execution environment, so Flutter analyze/build and fresh browser/responsive checks were not run for this submission. Existing Week 13 browser screenshots are prior baseline evidence only.
- The project remains a loopback classroom prototype, not production-ready.
