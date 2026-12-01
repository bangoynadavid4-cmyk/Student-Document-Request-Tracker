"""Loopback-only SA7 prototype. The notification destination is a local inbox."""
import argparse
import hashlib
import hmac
import re
from getpass import getpass
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

BUILD = 'P2-SA7-v2'
DAY = 86400
PHT = timezone(timedelta(hours=8))
TYPES = ('Certificate of Enrollment', 'Certificate of Grades (COG)',
         'Transcript of Records (TOR)', 'Certificate of Good Moral Character',
         'Certified Copy', 'Other (describe below)')
PAID_TYPE = 'Certified Copy'

ORIGINS = {'http://localhost:7357', 'http://127.0.0.1:7357'}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, name TEXT UNIQUE, role TEXT, salt BLOB, digest BLOB);
CREATE TABLE IF NOT EXISTS sessions(key TEXT PRIMARY KEY, username TEXT, expires INTEGER);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, request_id INTEGER, stamp INTEGER, actor TEXT, status TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, owner TEXT, document TEXT,
 payment TEXT, status TEXT, updated INTEGER, details TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, event_key TEXT UNIQUE, kind TEXT,
 audience TEXT, message TEXT, state TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0,
 due INTEGER, fault TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS inbox(job INTEGER PRIMARY KEY, audience TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, stamp INTEGER, event TEXT,
 job INTEGER, attempt INTEGER, result TEXT);
"""

class Problem(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)

class Service:
    def __init__(self, path):
        self.path = path
        with self.db() as db:
            db.executescript(SCHEMA)
            columns = {row['name'] for row in db.execute('PRAGMA table_info(requests)')}
            if 'details' not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN details TEXT NOT NULL DEFAULT ''")
            for table in ('jobs', 'inbox'):
                db.execute(f"UPDATE {table} SET audience='Staff' WHERE audience IN ('Records','Approver')")

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute('BEGIN IMMEDIATE')
                yield db
        finally:
            db.close()

    def enqueue(self, db, key, kind, audience, message, now):
        db.execute('INSERT OR IGNORE INTO jobs(event_key,kind,audience,message,due) VALUES(?,?,?,?,?)',
                   (key, kind, audience, message, now))

    def add_account(self, username, name, role, password):
        if role not in ('student', 'staff') or len(password) < 8:
            raise ValueError('Use a student or staff role and at least eight password characters.')
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 310000)
        with self.db() as db:
            db.execute('INSERT INTO users VALUES(?,?,?,?,?)',(username,name,role,salt,digest))

    def setup(self):
        accounts = [('student','Student A','student'),('staff','Staff','staff')]
        with self.db() as db:
            if db.execute("SELECT 1 FROM requests WHERE owner='Student B' LIMIT 1").fetchone():
                accounts.append(('student_b','Student B','student'))
        for username,name,role in accounts:
            with self.db() as db:
                exists = db.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone()
            if exists:
                continue
            while True:
                password = getpass(f'Create password for {username} (8+ characters): ')
                if len(password)>=8 and getpass('Confirm password: ')==password:
                    self.add_account(username,name,role,password)
                    break
                print('Passwords must match and have at least eight characters.')

    def record(self, db, rid, owner, state, actor, now, note=''):
        event = db.execute('INSERT INTO history(request_id,stamp,actor,status,note) VALUES(?,?,?,?,?)',
                           (rid,now,actor,state,note)).lastrowid
        key = f'status:{rid}:{state}'
        if db.execute('SELECT 1 FROM jobs WHERE event_key=?',(key,)).fetchone():
            key += f':{event}'
        self.enqueue(db,key,'status',owner,f'Request #{rid} • {state}',now)

    def tick(self, now):
        with self.db() as db:
            active = list(db.execute("SELECT * FROM requests WHERE status IN ('Submitted','Payment review','Validated','Processing')"))
            for row in active:
                for kind, age, audience in [('aging', DAY, 'Staff'), ('escalation', 2*DAY, 'Staff')]:
                    if now-row['updated'] >= age:
                        key = f"{kind}:{row['id']}:{row['status']}"
                        self.enqueue(db, key, kind, audience, f"Request #{row['id']} • {row['status']} • {kind}", now)
            day = datetime.fromtimestamp(now, PHT).date()
            self.enqueue(db, f'summary:{day}', 'summary', 'Staff',
                         f'{day} • {len(active)} pending at first daily scan', now)
            for j in db.execute("SELECT * FROM jobs WHERE state='pending' AND due<=? ORDER BY id LIMIT 50", (now,)).fetchall():
                n = j['attempts'] + 1
                failed = j['fault']=='permanent' or (j['fault']=='transient' and n==1)
                state = ('manual_review' if n>=3 else 'pending') if failed else 'delivered'
                if not failed:
                    db.execute('INSERT OR IGNORE INTO inbox VALUES(?,?,?)', (j['id'], j['audience'], j['message']))
                db.execute('UPDATE jobs SET state=?,attempts=?,due=? WHERE id=?',
                           (state,n,now+5*n,j['id']))
                result = ('retry_scheduled' if state=='pending' else state)
                db.execute('INSERT INTO audit(stamp,event,job,attempt,result) VALUES(?,?,?,?,?)',
                           (now,j['event_key'],j['id'],n,result))

    def api(self, method, path, body, token, now):
        if method=='GET' and path=='/health':
            return {'build':BUILD}
        with self.db() as db:
            if method=='POST' and path=='/session':
                username, password = body.get('username'), body.get('password')
                if not isinstance(username,str) or not isinstance(password,str):
                    raise Problem(401,'Enter your username and password.')
                user = db.execute('SELECT * FROM users WHERE username=?',(username.strip().lower(),)).fetchone()
                digest = hashlib.pbkdf2_hmac('sha256',password.encode(),user['salt'] if user else bytes(16),310000)
                if not user or not hmac.compare_digest(user['digest'],digest):
                    raise Problem(401,'Incorrect username or password.')
                token = secrets.token_urlsafe(32)
                db.execute('DELETE FROM sessions WHERE expires<=?',(now,))
                db.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),user['username'],now+8*3600))
                return {'token':token,'role':user['role'],'name':user['name']}
            key = hashlib.sha256(token.encode()).hexdigest()
            user = db.execute('SELECT u.* FROM users u JOIN sessions s ON s.username=u.username WHERE s.key=? AND s.expires>?',(key,now)).fetchone()
            if not user:
                raise Problem(401,'Sign in to continue.')
            actor,student = user['name'],user['role']=='student'
            if method=='POST' and path=='/logout':
                db.execute('DELETE FROM sessions WHERE key=?',(key,))
                return {'signed_out':True}
            if method=='GET' and path=='/dashboard':
                sql = 'SELECT id,owner,document,details,status,payment FROM requests'
                rows = db.execute(sql+(' WHERE owner=?' if student else '')+' ORDER BY id DESC',(actor,) if student else ())
                requests = []
                for row in rows:
                    item = dict(row)
                    item['history'] = [dict(h) for h in db.execute('SELECT stamp,actor,status,note FROM history WHERE request_id=? ORDER BY id',(row['id'],))]
                    requests.append(item)
                return {'requests':requests,'role':user['role'],'name':actor,
                    'inbox':[r[0] for r in db.execute('SELECT message FROM inbox WHERE audience=? ORDER BY job DESC',(actor if student else 'Staff',))],
                    'manual':[dict(r) for r in db.execute("SELECT id,message FROM jobs WHERE state='manual_review'")] if not student else []}
            if method=='POST' and path=='/requests':
                if not student:
                    raise Problem(403,'A student profile is required.')
                doc, ref, details = body.get('document'),body.get('payment',''),body.get('details')
                if doc not in TYPES or not isinstance(ref,str):
                    raise Problem(400,'Select a listed document and a valid demo reference.')
                if not isinstance(details,str) or not 1 <= len(details.strip()) <= 500:
                    raise Problem(400,'Describe your request in 1 to 500 characters.')
                if doc==PAID_TYPE and not re.fullmatch(r'DEMO-[0-9]{4}',ref):
                    raise Problem(400,'Enter a fictional reference such as DEMO-1234.')
                rid = db.execute('INSERT INTO requests(owner,document,payment,status,updated,details) VALUES(?,?,?,?,?,?)',
                                 (actor,doc,ref if doc==PAID_TYPE else '', 'Submitted',now,details.strip())).lastrowid
                self.record(db,rid,actor,'Submitted',actor,now)
                self.enqueue(db,f'new-request:{rid}','new_request','Staff',
                             f'New request #{rid} from {actor}: {doc}',now)
                return {'id':rid,'status':'Submitted'}
            bits = path.strip('/').split('/')
            if method=='POST' and len(bits)==3 and bits[1].isdigit():
                rid = int(bits[1])
                if bits[0]=='jobs' and bits[2]=='resolve':
                    if student:
                        raise Problem(403,'Records staff must handle manual review.')
                    changed = db.execute("UPDATE jobs SET state='resolved' WHERE id=? AND state='manual_review'",(rid,)).rowcount
                    if not changed:
                        raise Problem(409,'This job is no longer awaiting review.')
                    db.execute("INSERT INTO audit(stamp,event,job,attempt,result) SELECT ?,event_key,id,attempts,'resolved_by_records' FROM jobs WHERE id=?",(now,rid))
                    return {'state':'resolved'}
                if bits[0]=='requests' and bits[2] in ('advance','return','resubmit'):
                    r = db.execute('SELECT * FROM requests WHERE id=?',(rid,)).fetchone()
                    if not r or (student and r['owner']!=actor):
                        raise Problem(404,'Request unavailable.')
                    if body.get('from') != r['status']:
                        raise Problem(409,'Status changed. Refresh the queue.')
                    action = bits[2]
                    note = ''
                    if action=='return':
                        if student:
                            raise Problem(403,'Staff access required.')
                        if r['status'] not in ('Submitted','Payment review'):
                            raise Problem(409,'This request is past verification.')
                        note = body.get('note','')
                        if not isinstance(note,str) or not 1<=len(note.strip())<=240:
                            raise Problem(400,'Provide a reason of 1 to 240 characters.')
                        note = note.strip()
                        target = 'Returned'
                    elif action=='resubmit':
                        if not student:
                            raise Problem(403,'The request owner must resubmit.')
                        if r['status']!='Returned':
                            raise Problem(409,'Only returned requests can be corrected.')
                        doc,ref,details = body.get('document'), body.get('payment',''),body.get('details')
                        if doc not in TYPES or not isinstance(ref,str) or (doc==PAID_TYPE and not re.fullmatch(r'DEMO-[0-9]{4}',ref)):
                            raise Problem(400,'Check the document and demo payment reference.')
                        if not isinstance(details,str) or not 1 <= len(details.strip()) <= 500:
                            raise Problem(400,'Describe your request in 1 to 500 characters.')
                        db.execute('UPDATE requests SET document=?,payment=?,details=? WHERE id=?',
                                   (doc,ref if doc==PAID_TYPE else '',details.strip(),rid))
                        target = 'Submitted'
                    else:
                        steps = {'Submitted':'Payment review' if r['payment'] else 'Validated','Payment review':'Validated',
                                 'Validated':'Processing','Processing':'Released','Released':'Acknowledged'}
                        if r['status'] not in steps:
                            raise Problem(409,'No next step for this status.')
                        if student != (r['status']=='Released'):
                            raise Problem(403,'This action belongs to the other account role.')
                        target = steps[r['status']]
                    db.execute('UPDATE requests SET status=?,updated=? WHERE id=?',(target,now,rid))
                    self.record(db,rid,r['owner'],target,actor,now,note)
                    if action=='resubmit':
                        self.enqueue(db,f'resubmitted:{rid}:{now}','resubmitted','Staff',
                                     f'Request #{rid} corrected by {actor}',now)
                    return {'id':rid,'status':target}
        raise Problem(404,'Unknown route.')

def handler(service):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def reply(self, status, data):
            payload=json.dumps(data).encode()
            self.send_response(status)
            origin=self.headers.get('Origin')
            if origin in ORIGINS:
                self.send_header('Access-Control-Allow-Origin',origin)
            self.send_header('Access-Control-Allow-Headers','Content-Type, Authorization')
            self.send_header('Access-Control-Allow-Methods','GET, POST, OPTIONS')
            self.send_header('Content-Type','application/json; charset=utf-8')
            self.send_header('Content-Length',str(len(payload)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'")
            self.send_header('Vary','Origin')
            if status==405:
                self.send_header('Allow','GET, POST, OPTIONS')
            self.end_headers()
            self.wfile.write(payload)
        def dispatch(self):
            try:
                if self.headers.get('Origin') and self.headers['Origin'] not in ORIGINS:
                    raise Problem(403,'Unsupported browser origin.')
                if self.command=='OPTIONS':
                    return self.reply(200,{})
                if self.command not in ('GET','POST'):
                    raise Problem(405,'Method not allowed.')
                if self.command=='POST' and self.headers.get('Content-Type','').split(';',1)[0].strip().lower() != 'application/json':
                    raise Problem(415,'Content-Type must be application/json.')
                size=int(self.headers.get('Content-Length','0'))
                if not 0<=size<=8192:
                    raise Problem(413,'Body too large.')
                body=json.loads(self.rfile.read(size)) if size else {}
                if not isinstance(body,dict):
                    raise Problem(400,'Expected a JSON object.')
                data=service.api(self.command,urlsplit(self.path).path,body,
                                 self.headers.get('Authorization','').removeprefix('Bearer '),int(time.time()))
                self.reply(200,data)
            except Problem as err:
                self.reply(err.status,{'error':str(err)})
            except (ValueError,UnicodeError):
                self.reply(400,{'error':'Invalid JSON or length.'})
            except sqlite3.Error:
                self.reply(503,{'error':'Database unavailable. Retry shortly.'})
        do_GET=do_POST=do_OPTIONS=do_PUT=do_DELETE=do_PATCH=dispatch
    return Handler

def start_worker(service):
    def worker():
        while True:
            try:
                service.tick(int(time.time()))
            except sqlite3.Error:
                print('Worker: database unavailable; retrying in two seconds.',flush=True)
            time.sleep(2)
    threading.Thread(target=worker,daemon=True).start()

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--db',default=os.path.join(os.path.dirname(__file__),'tracker.sqlite'))
    args=parser.parse_args()
    service=Service(args.db)
    service.setup()
    http=ThreadingHTTPServer(('127.0.0.1',8092),handler(service))
    start_worker(service)
    print('P2-SA7-v2 listening on http://127.0.0.1:8092',flush=True)
    http.serve_forever()
