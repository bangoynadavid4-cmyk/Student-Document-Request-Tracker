"""Tracker-side sender. Reads Released requests from the tracker SQLite file, minimizes
them, encrypts the payload and posts it over verified HTTPS."""
import argparse
import http.client
import json
import socket
import sqlite3
import ssl
import sys

from . import crypto


def minimize(row, pseudo_key):
    """Only what the archive needs. Dropped on purpose: owner name, payment reference,
    history, notifications, accounts, sessions."""
    return {'request_id': row['id'], 'document': row['document'], 'status': row['status'],
            'details': row['details'], 'paid_verified': bool(row['payment']),
            'student_ref': crypto.pseudonym(pseudo_key, row['owner'])}


def released_rows(db_path):
    db = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    try:
        return list(db.execute("SELECT id,owner,document,details,payment,status FROM requests "
                               "WHERE status='Released' ORDER BY id"))
    finally:
        db.close()


class Client:
    def __init__(self, host, port, ca_file, ring, active_kid, token, pseudo_key, sender='tracker', timeout=5):
        if active_kid not in ring:
            raise crypto.ConfigError('active key id not in keyring')
        self.host, self.port, self.timeout = host, port, timeout
        self.ring, self.kid, self.token, self.pseudo, self.sender = ring, active_kid, token, pseudo_key, sender
        # create_default_context: certificate chain AND hostname verification on, TLS >= 1.2
        self.ctx = ssl.create_default_context(cafile=str(ca_file))
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def post_raw(self, body: bytes, token=None):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=self.timeout)
        try:
            conn.request('POST', '/exchange', body=body, headers={
                'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (self.token if token is None else token)})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read() or b'{}')
        finally:
            conn.close()

    def send_payload(self, payload, **seal_kw):
        env = crypto.seal(payload, self.ring[self.kid], self.kid, self.sender, **seal_kw)
        return env, self.post_raw(json.dumps(env).encode())

    def export(self, db_path):
        """Send every Released request. Returns per-request outcomes (no payload content)."""
        out = []
        for row in released_rows(db_path):
            payload = minimize(row, self.pseudo)
            try:
                env, (status, body) = self.send_payload(payload)
                ok = status == 200 and body.get('receipt') == crypto.payload_digest(payload)
                out.append({'request_id': row['id'], 'msg_id': env['header']['msg_id'], 'http': status,
                            'ok': ok, 'detail': body.get('error', 'receipt_verified' if ok else 'receipt_mismatch')})
            except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as exc:
                out.append({'request_id': row['id'], 'ok': False, 'http': None, 'detail': type(exc).__name__})
        return out


def main():
    p = argparse.ArgumentParser(description='Send Released requests to the records archive (laboratory)')
    p.add_argument('--db', required=True)
    p.add_argument('--ca', required=True)
    p.add_argument('--host', default='localhost')
    p.add_argument('--port', type=int, default=8443)
    a = p.parse_args()
    try:
        ring, active = crypto.load_keyring()
        client = Client(a.host, a.port, a.ca, ring, active, crypto.load_token(), crypto.load_pseudo_key())
    except crypto.ConfigError as exc:
        sys.exit(f'Not sending (fail closed): {exc}')
    for item in client.export(a.db):
        print(json.dumps(item))


if __name__ == '__main__':
    main()
