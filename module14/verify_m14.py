"""Module 14 verification harness. Run:  python3 module14/verify_m14.py [output_dir]

Uses fictional data, a throw-away TLS CA and random keys generated in memory. Drives the real
tracker code (backend/server.py) to create Released requests, then exercises the secure exchange.
Writes results.json/csv, receiver audit logs, TLS evidence and environment details.
"""
import csv
import warnings
import hashlib
import http.client
import json
import os
import platform
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'backend'))
from backend.server import Service, TYPES                      # the real tracker logic  # noqa: E402
from module14.secure_exchange import crypto, certs, receiver as rcv, sender as snd  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

warnings.simplefilter('ignore', DeprecationWarning)
PHT = timezone(timedelta(hours=8))
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / '2_Evidence_Files' / 'run1'
OUT.mkdir(parents=True, exist_ok=True)
RESULTS = []


def rec(tid, name, objective, expected, actual, passed, note=''):
    RESULTS.append({'id': tid, 'name': name, 'objective': objective, 'expected': expected,
                    'actual': actual, 'result': 'PASS' if passed else 'FAIL', 'note': note,
                    'time_utc': datetime.now(timezone.utc).strftime('%H:%M:%S.%f')[:-3]})
    print(f"{tid} {'PASS' if passed else 'FAIL'} {name}: expected={expected} actual={actual}", flush=True)


def tamper_b64(text, index=0):
    raw = bytearray(crypto.b64d(text))
    raw[index] ^= 0x01
    return crypto.b64e(bytes(raw))


def audit_lines(path):
    p = Path(path)
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    started = datetime.now(timezone.utc)
    # ---------- fictional keys / token (random, in memory only; never written to evidence)
    ring = {'k1': crypto.b64d(crypto.new_key()), 'k2': crypto.b64d(crypto.new_key())}
    token = secrets.token_urlsafe(32)
    pseudo = os.urandom(32)

    # ---------- tracker data via the real Service (fictional records)
    service = Service(tmp / 'tracker.sqlite')
    now = int(time.time())
    pws = {}
    for user, name, role in (('student', 'Student A', 'student'), ('staff', 'Staff', 'staff')):
        pws[user] = secrets.token_urlsafe(12)
        service.add_account(user, name, role, pws[user])
    tok = {u: service.api('POST', '/session', {'username': u, 'password': pws[u]}, '', now)['token'] for u in pws}
    plan = [(TYPES[1], 'Needed for scholarship application, fictional', ''),
            (TYPES[2], 'Transfer evaluation, fictional', ''),
            ('Certified Copy', 'Certified copy for visa file, fictional', 'DEMO-0042')]
    for doc, details, ref in plan:
        rid = service.api('POST', '/requests', {'document': doc, 'details': details, 'payment': ref}, tok['student'], now)['id']
        state = 'Submitted'
        while state != 'Released':
            state = service.api('POST', f'/requests/{rid}/advance', {'from': state}, tok['staff'], now)['status']
    rows = snd.released_rows(tmp / 'tracker.sqlite')

    # ---------- TLS material
    ca_key, ca_cert = certs.make_ca()
    s_key, s_cert = certs.make_server_cert(ca_key, ca_cert)
    certs.write_pair(tmp, 'ca', None, ca_cert)
    certs.write_pair(tmp, 'server', s_key, s_cert)
    bad_ca_key, bad_ca = certs.make_ca('Untrusted Lab CA')
    u_key, u_cert = certs.make_server_cert(bad_ca_key, bad_ca)
    certs.write_pair(tmp, 'untrusted', u_key, u_cert)
    e_key, e_cert = certs.make_server_cert(ca_key, ca_cert, expired=True)
    certs.write_pair(tmp, 'expired', e_key, e_cert)
    h_key, h_cert = certs.make_server_cert(ca_key, ca_cert, dns=('wrong.example',), ips=(), cn='wrong.example')
    certs.write_pair(tmp, 'wronghost', h_key, h_cert)

    def start(name, cert, key, rng=None):
        r = rcv.Receiver(tmp / f'{name}.sqlite', tmp / f'{name}-audit.jsonl', rng or ring, token)
        srv = rcv.serve(r, tmp / f'{cert}.crt', tmp / f'{cert}.key')
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return r, srv

    r_main, srv = start('main', 'server', 'server')
    client = snd.Client('localhost', srv.server_port, tmp / 'ca.crt', ring, 'k1', token, pseudo)
    main_audit = tmp / 'main-audit.jsonl'

    def archive_count(name='main'):
        import sqlite3
        return sqlite3.connect(tmp / f'{name}.sqlite').execute('SELECT COUNT(*) FROM received').fetchone()[0]

    def good_payload(i=0):
        row = rows[i]
        return snd.minimize(row, pseudo)

    # ===== T01 happy path through the real tracker data
    t0 = time.perf_counter()
    outcome = client.export(tmp / 'tracker.sqlite')
    dt_ms = (time.perf_counter() - t0) * 1000
    rec('T01', 'Success path: 3 Released requests exported', 'Integrity, confidentiality, accountability',
        '3 sent, 3x HTTP 200, 3 receipts verified, 3 archive rows',
        f"{len(outcome)} sent, http={[o['http'] for o in outcome]}, receipts_ok={[o['ok'] for o in outcome]}, archive_rows={archive_count()}",
        len(outcome) == 3 and all(o['ok'] and o['http'] == 200 for o in outcome) and archive_count() == 3,
        f'{dt_ms:.0f} ms total for 3 messages incl. TLS handshakes')

    # ===== T02 minimization and message-layer confidentiality
    env, _ = client.send_payload(good_payload(2))       # request #3 (Certified Copy) – a distinct msg id
    wire = json.dumps(env)
    leaks = [s for s in ('Student A', 'DEMO-0042', 'visa file', 'Certified Copy') if s in wire]
    db_bytes = (tmp / 'main.sqlite').read_bytes()
    stored = [s for s in ('Student A', 'DEMO-0042', 'visa file') if s.encode() in db_bytes]
    import sqlite3
    cols = [c[1] for c in sqlite3.connect(tmp / 'main.sqlite').execute('PRAGMA table_info(received)')]
    rec('T02', 'Data minimization and confidentiality of the envelope', 'Confidentiality, minimization',
        'No owner name, payment reference or free text in envelope or archive DB; no owner/payment column',
        f'envelope_leaks={leaks}, archive_leaks={stored}, columns={cols}',
        not leaks and not stored and 'owner' not in cols and 'payment' not in cols,
        'Replay of the same payload with a new message id counts as a distinct message by design')

    # ===== tamper / adverse cases on a valid envelope
    def fresh_env(i=0, **kw):
        return crypto.seal(good_payload(i), ring['k1'], 'k1', 'tracker', **kw)

    def send_env(env, tok_override=None, cl=None):
        return (cl or client).post_raw(json.dumps(env).encode(), tok_override)

    before = archive_count()
    e = fresh_env(); e['ciphertext'] = tamper_b64(e['ciphertext'], 3)
    st, body = send_env(e)
    rec('T03', 'Altered ciphertext', 'Integrity', 'HTTP 422 integrity_check_failed, nothing stored',
        f'HTTP {st} {body.get("error")}, stored_delta={archive_count()-before}', st == 422 and body.get('error') == 'integrity_check_failed' and archive_count() == before)

    e = fresh_env(); e['header']['ts'] += 1
    st1, b1 = send_env(e)
    e = fresh_env(); e['header']['sender'] = 'attacker'
    st2, b2 = send_env(e)
    rec('T04', 'Altered cleartext header (timestamp, sender)', 'Integrity of metadata (AAD)',
        'Both HTTP 422 integrity_check_failed', f'{st1} {b1.get("error")}; {st2} {b2.get("error")}',
        st1 == st2 == 422 and b1.get('error') == b2.get('error') == 'integrity_check_failed' and archive_count() == before)

    e = fresh_env(); e['nonce'] = tamper_b64(e['nonce'])
    st, body = send_env(e)
    e = fresh_env(); e['ciphertext'] = e['ciphertext'][:-8]
    st2, b2 = send_env(e)
    rec('T05', 'Altered nonce; truncated ciphertext', 'Integrity', 'HTTP 422 for both',
        f'{st} {body.get("error")}; {st2} {b2.get("error")}', st == 422 and st2 == 422 and archive_count() == before)

    e = fresh_env()
    s1, b1 = send_env(e)
    s2, b2 = send_env(e)
    rec('T06', 'Replay of an identical captured message', 'Replay resistance',
        'First 200 accepted, second 409 replay_detected, one stored row',
        f'{s1} {b1.get("result")}; {s2} {b2.get("error")}; stored_delta={archive_count()-before}',
        s1 == 200 and s2 == 409 and archive_count() == before + 1)
    before = archive_count()

    wrong = crypto.seal(good_payload(), os.urandom(32), 'k1', 'tracker')
    st, body = send_env(wrong)
    rec('T07', 'Wrong key (same key id)', 'Confidentiality/authenticity', 'HTTP 422 integrity_check_failed (same error as tamper)',
        f'{st} {body.get("error")}', st == 422 and body.get('error') == 'integrity_check_failed')

    st1, b1 = send_env(fresh_env(now=time.time() - 600))
    st2, b2 = send_env(fresh_env(now=time.time() + 600))
    rec('T08', 'Expired and future-dated messages (±600 s)', 'Freshness window 120 s', 'HTTP 410 stale_message for both',
        f'{st1} {b1.get("error")}; {st2} {b2.get("error")}', st1 == st2 == 410)

    st1, b1 = send_env(fresh_env(), tok_override='')
    st2, b2 = send_env(fresh_env(), tok_override='x' * len(token))
    st3, b3 = client.post_raw(json.dumps(fresh_env()).encode(), token[:-1])
    rec('T09', 'Missing, wrong and near-miss API token', 'Authentication', 'HTTP 401 unauthorized for all three',
        f'{st1}, {st2}, {st3}', st1 == st2 == st3 == 401 and archive_count() == before)

    cases = {}
    cases['not_json'] = client.post_raw(b'{not json')[0]
    cases['json_array'] = client.post_raw(b'[]')[0]
    cases['missing_fields'] = client.post_raw(b'{"header":{}}')[0]
    e = fresh_env(); e['header']['extra'] = 1; cases['extra_header_field'] = send_env(e)[0]
    e = fresh_env(); e['header']['alg'] = 'none'; cases['alg_none'] = send_env(e)[0]
    e = fresh_env(); e['header']['alg'] = 'A128CBC'; cases['alg_downgrade'] = send_env(e)[0]
    e = fresh_env(); e['header']['msg_id'] = "x\n{\"fake\":\"log line\"}"; cases['log_injection_id'] = send_env(e)[0]
    e = fresh_env(); e['header']['kid'] = 'nope'; cases['unknown_kid'] = send_env(e)[0]
    bad = good_payload(); bad['extra'] = 1
    cases['payload_extra_field'] = send_env(crypto.seal(bad, ring['k1'], 'k1', 'tracker'))[0]
    bad = good_payload(); bad['details'] = 12345
    cases['payload_type_confusion'] = send_env(crypto.seal(bad, ring['k1'], 'k1', 'tracker'))[0]
    bad = good_payload(); bad['details'] = 'x' * 501
    cases['payload_too_long'] = send_env(crypto.seal(bad, ring['k1'], 'k1', 'tracker'))[0]
    expected = {'not_json': 400, 'json_array': 400, 'missing_fields': 400, 'extra_header_field': 400, 'alg_none': 400,
                'alg_downgrade': 400, 'log_injection_id': 400, 'unknown_kid': 400, 'payload_extra_field': 422,
                'payload_type_confusion': 422, 'payload_too_long': 422}
    rec('T10', 'Malformed input and schema abuse (11 cases)', 'Input validation at boundary',
        json.dumps(expected, sort_keys=True), json.dumps(cases, sort_keys=True), cases == expected and archive_count() == before)

    st, body = client.post_raw(b'{"x":"' + b'a' * 5000 + b'"}')
    rec('T11', 'Oversized body (5 KB > 4 KB limit)', 'Availability / resource bound', 'HTTP 413', f'{st} {body.get("error")}', st == 413)

    # ===== TLS adverse cases: each on its own receiver; no request may reach the application layer
    tls_results = {}
    for label, cert in (('untrusted_ca', 'untrusted'), ('expired_cert', 'expired'), ('hostname_mismatch', 'wronghost')):
        r2, s2 = start('tls_' + label, cert, cert)
        c2 = snd.Client('localhost', s2.server_port, tmp / 'ca.crt', ring, 'k1', token, pseudo)
        try:
            c2.send_payload(good_payload())
            tls_results[label] = 'SENT (unexpected)'
        except ssl.SSLCertVerificationError as exc:
            tls_results[label] = f'refused: {exc.verify_message}'
        except Exception as exc:                                   # noqa: BLE001
            tls_results[label] = f'error {type(exc).__name__}'
        time.sleep(0.2)
        app_events = [a for a in audit_lines(tmp / f'tls_{label}-audit.jsonl') if a['event'] in ('accepted', 'rejected')]
        tls_results[label] += f' | app_events={len(app_events)}'
        s2.shutdown()
    ok = all(v.startswith('refused') and v.endswith('app_events=0') for v in tls_results.values())
    rec('T12', 'Invalid certificates: untrusted CA, expired, wrong hostname', 'Transport authenticity',
        'Client refuses all three before any data is sent (0 application events)', json.dumps(tls_results), ok)

    # plain HTTP to TLS port, and legacy TLS
    try:
        c = http.client.HTTPConnection('127.0.0.1', srv.server_port, timeout=3)
        c.request('POST', '/exchange', body=b'{}', headers={'Authorization': 'Bearer ' + token})
        c.getresponse().read()
        plain = 'response received (unexpected)'
    except Exception as exc:                                       # noqa: BLE001
        plain = f'refused: {type(exc).__name__}'
    old = ssl.create_default_context(cafile=str(tmp / 'ca.crt'))
    try:
        old.maximum_version = ssl.TLSVersion.TLSv1_1
        c = http.client.HTTPSConnection('localhost', srv.server_port, context=old, timeout=3)
        c.request('GET', '/'); c.getresponse()
        legacy = 'TLS 1.1 accepted (unexpected)'
    except Exception as exc:                                       # noqa: BLE001
        legacy = f'refused: {type(exc).__name__}'
    c = http.client.HTTPSConnection('localhost', srv.server_port, context=client.ctx, timeout=3)
    c.connect()
    negotiated = f'{c.sock.version()} / {c.sock.cipher()[0]}'
    c.close()
    rec('T13', 'Plain HTTP and legacy TLS 1.1 against the HTTPS port', 'Transport confidentiality',
        'Both refused; normal client negotiates TLS 1.2+', f'plain_http={plain}; tls1.1={legacy}; negotiated={negotiated}',
        plain.startswith('refused') and legacy.startswith('refused') and negotiated.startswith(('TLSv1.2', 'TLSv1.3')))

    # ===== key handling / fail closed
    cfg = {}
    for label, env in {
        'no_keyring': {},
        'short_key': {'EXCHANGE_KEYRING': 'k1=' + crypto.b64e(os.urandom(16))},
        'bad_base64': {'EXCHANGE_KEYRING': 'k1=***'},
        'active_not_in_ring': {'EXCHANGE_KEYRING': 'k1=' + crypto.b64e(os.urandom(32)), 'EXCHANGE_ACTIVE_KID': 'k9'},
    }.items():
        try:
            crypto.load_keyring(env); cfg[label] = 'ACCEPTED'
        except crypto.ConfigError:
            cfg[label] = 'ConfigError'
    try:
        crypto.load_token({'EXCHANGE_API_TOKEN': 'short'}); cfg['short_token'] = 'ACCEPTED'
    except crypto.ConfigError:
        cfg['short_token'] = 'ConfigError'
    proc = subprocess.run([sys.executable, '-m', 'module14.secure_exchange.receiver', '--cert', str(tmp / 'server.crt'),
                           '--key', str(tmp / 'server.key'), '--db', str(tmp / 'x.sqlite'), '--audit', str(tmp / 'x.jsonl')],
                          cwd=ROOT, env={'PATH': os.environ.get('PATH', '')}, capture_output=True, text=True, timeout=20)
    cfg['receiver_process_without_keys'] = f'exit={proc.returncode}'
    rec('T14', 'Missing or malformed key material fails closed', 'Key protection', 'All refused; receiver process exits non-zero without listening',
        json.dumps(cfg), set(v for k, v in cfg.items() if k != 'receiver_process_without_keys') == {'ConfigError'} and proc.returncode != 0,
        'stderr: ' + proc.stderr.strip()[:90])

    # ===== key rotation
    r_a, s_a = start('rot_both', 'server', 'server', {'k1': ring['k1'], 'k2': ring['k2']})
    r_b, s_b = start('rot_new', 'server', 'server', {'k2': ring['k2']})
    ca = snd.Client('localhost', s_a.server_port, tmp / 'ca.crt', ring, 'k1', token, pseudo)
    cb = snd.Client('localhost', s_b.server_port, tmp / 'ca.crt', ring, 'k1', token, pseudo)
    a1 = ca.send_payload(good_payload())[1][0]
    ca.kid = 'k2'; a2 = ca.send_payload(good_payload())[1][0]
    b1 = cb.send_payload(good_payload())[1]
    cb.kid = 'k2'; b2 = cb.send_payload(good_payload())[1][0]
    rec('T15', 'Key rotation overlap and retirement', 'Key lifecycle',
        'Overlap: k1=200,k2=200. After retiring k1: k1=400 unknown_key_id, k2=200',
        f'overlap k1={a1} k2={a2}; retired k1={b1[0]} {b1[1].get("error")}, k2={b2}',
        a1 == 200 and a2 == 200 and b1[0] == 400 and b1[1].get('error') == 'unknown_key_id' and b2 == 200)
    s_a.shutdown(); s_b.shutdown()

    # ===== nonce uniqueness
    N = 20000
    pl = good_payload()
    nonces, cts = set(), set()
    for _ in range(N):
        e = crypto.seal(pl, ring['k1'], 'k1', 'tracker')
        nonces.add(e['nonce']); cts.add(e['ciphertext'])
    rec('T16', f'Nonce and ciphertext uniqueness over {N:,} seals of the same plaintext', 'Correct AEAD use',
        f'{N} unique nonces and {N} unique ciphertexts', f'{len(nonces)} nonces, {len(cts)} ciphertexts', len(nonces) == N and len(cts) == N,
        'Random 96-bit nonces: collision probability negligible below ~2^32 messages per key (NIST SP 800-38D)')

    # ===== pseudonym vs plain hash
    cand = ['Student A', 'Student B', 'Student C']
    plain_hash = hashlib.sha256(b'Student A').hexdigest()
    guess = [c for c in cand if hashlib.sha256(c.encode()).hexdigest() == plain_hash]
    keyed = crypto.pseudonym(pseudo, 'Student A')
    guess_keyed = [c for c in cand if hashlib.sha256(c.encode()).hexdigest()[:24] == keyed or crypto.pseudonym(os.urandom(32), c) == keyed]
    rec('T17', 'Unkeyed hash vs keyed pseudonym for student identity', 'Appropriate use of hashing/HMAC',
        'Dictionary guess recovers the name from SHA-256, not from the HMAC pseudonym; pseudonym is stable per student',
        f'sha256_guess={guess}; hmac_guess={guess_keyed}; stable={crypto.pseudonym(pseudo, "Student A") == keyed}; differs_per_student={crypto.pseudonym(pseudo, "Student B") != keyed}',
        guess == ['Student A'] and guess_keyed == [] and crypto.pseudonym(pseudo, 'Student B') != keyed)

    # ===== Part 3 controlled failure: v0 design (GCM without AAD) vs v1 (header bound as AAD)
    def seal_v0(payload, key, kid, mid, ts):
        header = {'v': 1, 'alg': 'A256GCM', 'kid': kid, 'msg_id': mid, 'ts': ts, 'sender': 'tracker'}
        nonce = os.urandom(12)
        return {'header': header, 'nonce': crypto.b64e(nonce),
                'ciphertext': crypto.b64e(AESGCM(key).encrypt(nonce, crypto.canonical(payload), None))}

    def open_v0(env, key):
        h = env['header']
        crypto.check_header(h)
        if abs(time.time() - h['ts']) > crypto.MAX_SKEW:
            raise crypto.Rejected(410, 'stale_message')
        return AESGCM(key).decrypt(crypto.b64d(env['nonce']), crypto.b64d(env['ciphertext']), None)

    old_env = seal_v0(good_payload(), ring['k1'], 'k1', '11111111-1111-4111-8111-111111111111', int(time.time()) - 3600)
    reframed = json.loads(json.dumps(old_env))
    reframed['header'].update(ts=int(time.time()), msg_id='22222222-2222-4222-8222-222222222222')
    try:
        open_v0(old_env, ring['k1']); v0_old = 'accepted'
    except Exception:                                               # noqa: BLE001
        v0_old = 'rejected'
    try:
        open_v0(reframed, ring['k1']); v0_re = 'ACCEPTED (replay succeeds)'
    except Exception:                                               # noqa: BLE001
        v0_re = 'rejected'
    v1_old = crypto.seal(good_payload(), ring['k1'], 'k1', 'tracker', now=time.time() - 3600)
    v1_re = json.loads(json.dumps(v1_old)); v1_re['header'].update(ts=int(time.time()),
                                                                    msg_id='33333333-3333-4333-8333-333333333333')
    try:
        crypto.open_envelope(v1_re, ring); v1_res = 'ACCEPTED'
    except crypto.Rejected as exc:
        v1_res = f'rejected {exc.status} {exc.code}'
    rec('F01', 'Controlled failure: re-stamped captured message, v0 (no AAD) vs v1 (header authenticated)',
        'Integrity of metadata / replay window',
        'Prediction: v0 accepts the re-stamped message (flaw); v1 rejects it',
        f'v0 stale original={v0_old}; v0 re-stamped={v0_re}; v1 re-stamped={v1_res}',
        v0_old == 'rejected' and v0_re.startswith('ACCEPTED') and v1_res.startswith('rejected 422'),
        'Improvement applied: header canonical JSON passed as AAD in AESGCM.encrypt/decrypt')

    # ===== regression: re-run success path after the above (state unchanged)
    again = client.export(tmp / 'tracker.sqlite')
    rec('F02', 'Regression after fix: success path again', 'No behavioural regression',
        'Message ids are new, so HTTP 200 for all 3 again', f'http={[o["http"] for o in again]}, receipts_ok={[o["ok"] for o in again]}',
        all(o['ok'] for o in again))

    # ===== latency
    lat = []
    for _ in range(50):
        t = time.perf_counter(); client.send_payload(good_payload()); lat.append((time.perf_counter() - t) * 1000)
    lat.sort()
    rec('P01', 'Latency of 50 sequential seal+HTTPS+open exchanges (new TLS handshake each)', 'Performance observation',
        'Observation only (no threshold set)', f'median={lat[25]:.1f} ms, p95={lat[47]:.1f} ms, max={lat[-1]:.1f} ms', True,
        'Loopback, single machine; not representative of a campus network')

    # ===== audit log hygiene
    logs = ''.join(p.read_text() for p in tmp.glob('*-audit.jsonl'))
    secrets_to_find = [token, crypto.b64e(ring['k1']), crypto.b64e(ring['k2']), crypto.b64e(pseudo),
                       'Student A', 'DEMO-0042', 'scholarship', 'visa file', 'Needed for']
    found = [s[:6] + '…' for s in secrets_to_find if s in logs]
    parsed = all(json.loads(x) for x in logs.splitlines())
    events = {}
    for a in audit_lines(main_audit):
        events[a['code']] = events.get(a['code'], 0) + 1
    rec('A01', 'Audit logs exclude secrets and personal data; injection attempt stayed one JSON line', 'Accountability without leakage',
        'No key, token or personal text in any audit log; every line valid JSON', f'leaks_found={found}; all_lines_json={parsed}; main_log_codes={events}',
        not found and parsed)

    # ===== TLS evidence with openssl (live server)
    tls_txt = []
    def s_client(args):
        pr = subprocess.run(['openssl', 's_client', '-connect', f'localhost:{srv.server_port}', '-servername', 'localhost'] + args,
                            input=b'', capture_output=True, timeout=15)
        return (pr.stdout + pr.stderr).decode(errors='replace')
    keep = ('Protocol', 'Cipher', 'Verification', 'Verify return', 'verify error', 'Peer certificate', 'Server certificate', 'subject=', 'issuer=', 'alert', 'Verified peername', 'Peer Temp Key', 'Signature type')
    for title, args in (('Trusted CA, default protocols', ['-CAfile', str(tmp / 'ca.crt'), '-verify_hostname', 'localhost']),
                        ('No trusted CA supplied', ['-no-CAfile', '-no-CApath']),
                        ('Forced TLS 1.1', ['-CAfile', str(tmp / 'ca.crt'), '-tls1_1']),
                        ('Forced TLS 1.2', ['-CAfile', str(tmp / 'ca.crt'), '-tls1_2'])):
        text = s_client(args)
        tls_txt.append(f'### {title}\n' + '\n'.join(l for l in text.splitlines() if any(k in l for k in keep)) + '\n')
    (OUT / 'tls-evidence.txt').write_text(f'openssl: {subprocess.run(["openssl","version"],capture_output=True,text=True).stdout.strip()}\n\n' + '\n'.join(tls_txt))
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert((tmp / 'server.crt').read_text())).hexdigest()

    shutil.copy(main_audit, OUT / 'receiver-audit-main.jsonl')
    srv.shutdown()

# ---------- write evidence
fails = [r for r in RESULTS if r['result'] != 'PASS']
(OUT / 'results.json').write_text(json.dumps({
    'started_utc': started.isoformat(timespec='seconds'), 'started_manila': started.astimezone(PHT).isoformat(timespec='seconds'),
    'total': len(RESULTS), 'passed': len(RESULTS) - len(fails), 'failed': len(fails), 'results': RESULTS}, indent=1))
with open(OUT / 'results.csv', 'w', newline='', encoding='utf-8') as fh:
    w = csv.DictWriter(fh, fieldnames=list(RESULTS[0])); w.writeheader(); w.writerows(RESULTS)
import cryptography                                                  # noqa: E402
(OUT / 'environment.txt').write_text('\n'.join([
    f'Run started (UTC): {started.isoformat(timespec="seconds")}', f'Run started (Asia/Manila): {started.astimezone(PHT).isoformat(timespec="seconds")}',
    f'Build under test: module14 secure_exchange v{crypto.VERSION} ({crypto.ALG}), tracker build P2-SA7-v2',
    f'Python: {platform.python_version()} ({platform.platform()})', f'cryptography library: {cryptography.__version__}',
    f'OpenSSL (Python ssl): {ssl.OPENSSL_VERSION}', f'Ephemeral server certificate SHA-256: {fp}',
    'Test data: fictional (Student A, Staff, DEMO-0042); keys, token and certificates generated in memory/temp dir and discarded',
    f'Totals: {len(RESULTS)} checks, {len(RESULTS)-len(fails)} passed, {len(fails)} failed']) + '\n')
print(f'\n{len(RESULTS)} checks, {len(fails)} failed -> {OUT}')
sys.exit(1 if fails else 0)
