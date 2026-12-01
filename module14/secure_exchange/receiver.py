"""Records-archive receiver: HTTPS endpoint POST /exchange.

Order of checks: size -> bearer token -> JSON -> header/freshness/key -> authenticated
decryption -> payload schema -> single-use message id (replay) -> store minimal record.
The audit log records outcomes and correlation ids only: never keys, tokens or payloads.
"""
import argparse
import hmac
import json
import os
import re
import sqlite3
import ssl
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import crypto

MAX_BODY = 4096
SCHEMA = """CREATE TABLE IF NOT EXISTS received(msg_id TEXT PRIMARY KEY, received_at INTEGER, kid TEXT,
 request_id INTEGER, student_ref TEXT, document TEXT, status TEXT, paid_verified INTEGER, details_len INTEGER)"""


class Receiver:
    def __init__(self, db_path, audit_path, keyring, token, clock=time.time):
        self.db_path, self.audit_path = str(db_path), str(audit_path)
        self.keyring, self.token, self.clock = keyring, token, clock
        self.lock = threading.Lock()
        with sqlite3.connect(self.db_path) as db:
            db.execute(SCHEMA)

    def audit(self, corr, event, status, code, kid=None, peer=None):
        line = {'ts': int(self.clock()), 'corr': corr, 'event': event, 'status': status,
                'code': code, 'kid': kid, 'peer': peer}
        with self.lock, open(self.audit_path, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(line) + '\n')

    def process(self, auth_header, raw, peer=None):
        """Returns (status, body). Never raises for bad input."""
        corr = str(uuid.uuid4())                         # request id when msg_id is not trusted yet
        kid = None
        try:
            presented = auth_header[7:] if auth_header.startswith('Bearer ') else ''
            if not hmac.compare_digest(presented.encode(), self.token.encode()):
                raise crypto.Rejected(401, 'unauthorized')
            try:
                env = json.loads(raw)
            except (ValueError, UnicodeError):
                raise crypto.Rejected(400, 'malformed_json') from None
            if isinstance(env, dict) and isinstance(env.get('header'), dict):
                mid, k = env['header'].get('msg_id'), env['header'].get('kid')
                corr = mid if isinstance(mid, str) and crypto.UUID_RE.fullmatch(mid) else corr
                kid = k if isinstance(k, str) and crypto.KID_RE.fullmatch(k) else None
            header, payload = crypto.open_envelope(env, self.keyring, now=self.clock())
            with sqlite3.connect(self.db_path) as db:
                try:
                    db.execute('INSERT INTO received VALUES(?,?,?,?,?,?,?,?,?)',
                               (header['msg_id'], int(self.clock()), header['kid'], payload['request_id'],
                                payload['student_ref'], payload['document'], payload['status'],
                                int(payload['paid_verified']), len(payload['details'])))
                except sqlite3.IntegrityError:
                    raise crypto.Rejected(409, 'replay_detected') from None
            self.audit(corr, 'accepted', 200, 'ok', kid, peer)
            return 200, {'result': 'accepted', 'msg_id': header['msg_id'],
                         'receipt': crypto.payload_digest(payload)}
        except crypto.Rejected as err:
            self.audit(corr, 'rejected', err.status, err.code, kid, peer)
            return err.status, {'error': err.code}
        except sqlite3.Error:
            self.audit(corr, 'error', 503, 'storage_unavailable', kid, peer)
            return 503, {'error': 'storage_unavailable'}


def make_handler(receiver):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'
        def log_message(self, *a):
            pass
        def setup(self):
            # Handshake runs in the worker thread with a timeout so a silent client cannot stall accept().
            self.request.settimeout(10)
            try:
                self.request.do_handshake()
            except (ssl.SSLError, OSError) as exc:
                receiver.audit(str(uuid.uuid4()), 'tls_handshake_failed', 0, type(exc).__name__, None,
                               self.client_address[0])
                raise
            super().setup()
        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(data)
        def do_POST(self):
            if self.path != '/exchange':
                return self.reply(404, {'error': 'not_found'})
            try:
                size = int(self.headers.get('Content-Length', '-1'))
            except ValueError:
                size = -1
            if not 0 < size <= MAX_BODY:
                receiver.audit(str(uuid.uuid4()), 'rejected', 413, 'body_size', None, self.client_address[0])
                return self.reply(413, {'error': 'body_size'})
            raw = self.rfile.read(size)
            status, body = receiver.process(self.headers.get('Authorization', ''), raw, self.client_address[0])
            self.reply(status, body)
        def do_GET(self):
            self.reply(404, {'error': 'not_found'})
    return Handler


def tls_context(cert_file, key_file):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


def serve(receiver, cert_file, key_file, host='127.0.0.1', port=0):
    """Create a TLS server bound to loopback. Caller runs serve_forever()."""
    srv = ThreadingHTTPServer((host, port), make_handler(receiver))
    srv.socket = tls_context(cert_file, key_file).wrap_socket(srv.socket, server_side=True,
                                                              do_handshake_on_connect=False)
    srv.handle_error = lambda request, client_address: None   # failures are already audited
    return srv


def main():
    p = argparse.ArgumentParser(description='Records-archive receiver (laboratory)')
    p.add_argument('--cert', required=True)
    p.add_argument('--key', required=True)
    p.add_argument('--db', default='archive.sqlite')
    p.add_argument('--audit', default='receiver-audit.jsonl')
    p.add_argument('--port', type=int, default=8443)
    a = p.parse_args()
    try:
        ring, _ = crypto.load_keyring()
        token = crypto.load_token()
    except crypto.ConfigError as exc:
        sys.exit(f'Refusing to start (fail closed): {exc}')
    srv = serve(Receiver(a.db, a.audit, ring, token), a.cert, a.key, port=a.port)
    print(f'Receiver on https://localhost:{srv.server_port}/exchange', flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
