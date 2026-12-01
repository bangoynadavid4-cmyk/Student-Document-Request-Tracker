"""Repository secret/sensitive-file scan with a positive control. Usage: python3 module14/scan_secrets.py [root] [out]"""
import re, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path

PATTERNS = {
    'private key block': re.compile(r'-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----'),
    'bearer token literal': re.compile(r'Bearer\s+[A-Za-z0-9_\-\.]{24,}'),
    'secret-like assignment': re.compile(r'(?i)(?:api[_-]?key|secret|token|passwd|password|keyring|pseudo_key)\s*[=:]\s*[\'"]?[A-Za-z0-9_\-+/]{32,}'),
    'long base64url string (>=43 chars)': re.compile(r'(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])'),
}
RISKY_NAMES = ('.env', '.pem', '.key', '.p12', '.pfx', '.sqlite', '.sqlite3', '.db')
SKIP_DIRS = {'.git', '.dart_tool', 'node_modules', '__pycache__', 'canvaskit'}
TEXT_EXT = {'.py', '.dart', '.md', '.txt', '.json', '.jsonl', '.csv', '.yaml', '.yml', '.html', '.cmd', '.example', '.lock', ''}

def scan(root: Path):
    hits, risky, n = [], [], 0
    for p in sorted(root.rglob('*')):
        if not p.is_file() or SKIP_DIRS & set(p.parts):
            continue
        rel = p.relative_to(root)
        if p.name == '.env.example':
            pass
        elif p.name == '.env' or p.suffix in RISKY_NAMES:
            risky.append(str(rel))
        if p.suffix not in TEXT_EXT and p.name != '.env.example':
            continue
        try:
            text = p.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
        n += 1
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in PATTERNS.items():
                if rx.search(line):
                    hits.append((str(rel), i, name))
    return n, hits, risky

if __name__ == '__main__':
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]).resolve()
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    with tempfile.TemporaryDirectory() as t:                       # positive control: scanner must catch a planted canary
        (Path(t) / 'canary.py').write_text("EXCHANGE_API_TOKEN = '" + 'abcdefghij' * 4 + "'\n-----BEGIN " + "PRIVATE KEY-----\n")
        (Path(t) / 'x.sqlite').write_bytes(b'')
        _, ch, cr = scan(Path(t))
    control = len(ch) >= 2 and cr == ['x.sqlite']
    n, hits, risky = scan(root)
    lines = [f'Secret scan  {datetime.now(timezone.utc).isoformat(timespec="seconds")}', f'Root: {root.name}',
             f'Positive control (planted canary detected): {"PASS" if control else "FAIL"}',
             f'Text files scanned: {n}', f'Pattern hits: {len(hits)}']
    lines += [f'  {f}:{ln}  {name}' for f, ln, name in hits]
    lines += [f'Risky file names present: {len(risky)}'] + [f'  {r}' for r in risky]
    lines.append('RESULT: ' + ('CLEAN' if control and not hits and not risky else 'REVIEW NEEDED'))
    text = '\n'.join(lines) + '\n'
    print(text)
    if out: out.write_text(text)
    sys.exit(0 if control and not hits and not risky else 1)
