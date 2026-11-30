"""Message protection for the tracker -> records-archive exchange (Module 14).

Design: AES-256-GCM (authenticated encryption, `cryptography` library) with the
cleartext header bound as Additional Authenticated Data (AAD). Keys come from the
environment only. Nothing here implements a cipher or mode by hand.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = 1
ALG = 'A256GCM'
MAX_SKEW = 120            # seconds a message stays acceptable (freshness window)
HEADER_FIELDS = {'v', 'alg', 'kid', 'msg_id', 'ts', 'sender'}
KID_RE = re.compile(r'[A-Za-z0-9_-]{1,32}')
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
PAYLOAD_FIELDS = {'request_id': int, 'document': str, 'status': str,
                  'details': str, 'paid_verified': bool, 'student_ref': str}


class ConfigError(Exception):
    """Missing or malformed key material / settings. Callers must fail closed."""


class Rejected(Exception):
    """A message was refused. `code` is safe to show to the (authenticated) sender."""
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def b64d(text) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]*', text):
        raise ValueError('bad base64url')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def new_key() -> str:
    """Generate a fresh 256-bit key (base64url). Used only by the test harness."""
    return b64e(os.urandom(32))


def load_keyring(env=None):
    """EXCHANGE_KEYRING='kid=b64key,kid2=b64key' ; EXCHANGE_ACTIVE_KID selects the sealing key."""
    env = os.environ if env is None else env
    raw = env.get('EXCHANGE_KEYRING', '').strip()
    if not raw:
        raise ConfigError('EXCHANGE_KEYRING is not set')
    ring = {}
    for item in raw.split(','):
        kid, _, text = item.partition('=')
        kid = kid.strip()
        if not KID_RE.fullmatch(kid):
            raise ConfigError('invalid key id')
        try:
            key = b64d(text.strip())
        except (ValueError, binascii.Error):
            raise ConfigError(f'key {kid} is not valid base64url') from None
        if len(key) != 32:
            raise ConfigError(f'key {kid} must be exactly 32 bytes')
        ring[kid] = key
    active = env.get('EXCHANGE_ACTIVE_KID', '').strip()
    if active and active not in ring:
        raise ConfigError('EXCHANGE_ACTIVE_KID is not in the keyring')
    return ring, active


def load_token(env=None) -> str:
    env = os.environ if env is None else env
    token = env.get('EXCHANGE_API_TOKEN', '')
    if len(token) < 32:
        raise ConfigError('EXCHANGE_API_TOKEN missing or shorter than 32 characters')
    return token


def load_pseudo_key(env=None) -> bytes:
    env = os.environ if env is None else env
    try:
        key = b64d(env.get('EXCHANGE_PSEUDO_KEY', ''))
    except (ValueError, binascii.Error):
        raise ConfigError('EXCHANGE_PSEUDO_KEY is not valid base64url') from None
    if len(key) != 32:
        raise ConfigError('EXCHANGE_PSEUDO_KEY must be 32 bytes')
    return key


def pseudonym(pseudo_key: bytes, owner: str) -> str:
    """Keyed pseudonym (HMAC-SHA256). A plain SHA-256 of a name is guessable offline."""
    return hmac.new(pseudo_key, owner.encode(), hashlib.sha256).hexdigest()[:24]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def seal(payload: dict, key: bytes, kid: str, sender: str, now=None, msg_id=None) -> dict:
    """Return an envelope {header, nonce, ciphertext}. The header is authenticated (AAD)."""
    header = {'v': VERSION, 'alg': ALG, 'kid': kid, 'msg_id': msg_id or str(uuid.uuid4()),
              'ts': int(time.time() if now is None else now), 'sender': sender}
    nonce = os.urandom(12)                       # 96-bit random nonce, fresh per message
    ct = AESGCM(key).encrypt(nonce, canonical(payload), canonical(header))
    return {'header': header, 'nonce': b64e(nonce), 'ciphertext': b64e(ct)}


def check_header(header):
    if not isinstance(header, dict) or set(header) != HEADER_FIELDS:
        raise Rejected(400, 'malformed_header')
    if header['v'] != VERSION or header['alg'] != ALG:          # no algorithm negotiation
        raise Rejected(400, 'unsupported_algorithm')
    if not (isinstance(header['kid'], str) and KID_RE.fullmatch(header['kid'])):
        raise Rejected(400, 'malformed_header')
    if not (isinstance(header['msg_id'], str) and UUID_RE.fullmatch(header['msg_id'])):
        raise Rejected(400, 'malformed_header')
    if not (isinstance(header['ts'], int) and not isinstance(header['ts'], bool)):
        raise Rejected(400, 'malformed_header')
    if not (isinstance(header['sender'], str) and re.fullmatch(r'[a-z0-9_.-]{1,40}', header['sender'])):
        raise Rejected(400, 'malformed_header')


def check_payload(payload):
    if not isinstance(payload, dict) or set(payload) != set(PAYLOAD_FIELDS):
        raise Rejected(422, 'invalid_payload')
    for name, kind in PAYLOAD_FIELDS.items():
        value = payload[name]
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise Rejected(422, 'invalid_payload')
    if payload['request_id'] < 1 or not 1 <= len(payload['details']) <= 500:
        raise Rejected(422, 'invalid_payload')


def open_envelope(env: dict, keyring: dict, now=None, max_skew=MAX_SKEW):
    """Validate, check freshness, authenticate and decrypt. Raises Rejected on any failure.
    Wrong key, altered header, altered ciphertext and altered nonce all give the same
    outward error so the response is not a decryption oracle."""
    if not isinstance(env, dict) or set(env) != {'header', 'nonce', 'ciphertext'}:
        raise Rejected(400, 'malformed_envelope')
    header = env['header']
    check_header(header)
    now = time.time() if now is None else now
    if abs(now - header['ts']) > max_skew:
        raise Rejected(410, 'stale_message')
    key = keyring.get(header['kid'])
    if key is None:
        raise Rejected(400, 'unknown_key_id')
    try:
        nonce, ct = b64d(env['nonce']), b64d(env['ciphertext'])
    except (ValueError, binascii.Error):
        raise Rejected(400, 'malformed_envelope') from None
    if len(nonce) != 12 or len(ct) < 16:
        raise Rejected(400, 'malformed_envelope')
    try:
        plain = AESGCM(key).decrypt(nonce, ct, canonical(header))
    except InvalidTag:
        raise Rejected(422, 'integrity_check_failed') from None
    try:
        payload = json.loads(plain)
    except ValueError:
        raise Rejected(422, 'invalid_payload') from None
    check_payload(payload)
    return header, payload


def payload_digest(payload: dict) -> str:
    """Receipt value: lets the sender confirm the receiver recovered the exact plaintext."""
    return hashlib.sha256(canonical(payload)).hexdigest()
