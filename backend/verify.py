"""Run HTTP integration checks against a fresh isolated SQLite file."""
import hashlib
import json
import platform
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from http.server import ThreadingHTTPServer
from server import Service, handler, BUILD, DAY, TYPES

root = Path(__file__).resolve().parents[1]
out = root/'evidence'/'rerun'
out.mkdir(parents=True, exist_ok=True)
results = []
def check(label, expected, actual):
    results.append(dict(case=label,expected=expected,actual=actual,passed=expected==actual))
    assert expected==actual,(label,expected,actual)

with tempfile.TemporaryDirectory() as temp:
    service=Service(Path(temp)/'verify.sqlite')
    http=ThreadingHTTPServer(('127.0.0.1',0),handler(service))
    threading.Thread(target=http.serve_forever,daemon=True).start()
    def call(path,actor=None,body=None):
        headers={'Content-Type':'application/json'}
        if actor: headers['Authorization']='Bearer '+tokens[actor]
        req=Request(f'http://127.0.0.1:{http.server_port}'+path,
                    data=json.dumps(body).encode() if body is not None else None,headers=headers)
        try:
            with urlopen(req,timeout=5) as r: return r.status,json.load(r)
        except HTTPError as e: return e.code,json.load(e)
    import secrets
    accounts = {'Student A':('student','student'),'Student B':('student_b','student'),'Staff':('staff','staff')}
    tokens = {}
    for name,(username,role) in accounts.items():
        pw=secrets.token_urlsafe(16)
        service.add_account(username,name,role,pw)
        login=call('/session',body={'username':username,'password':pw,'role':'staff'})[1]
        check('Server derives role for '+username,role,login['role'])
        tokens[name]=login['token']
    check('Invalid password',401,call('/session',body={'username':'staff','password':'wrong'})[0])
    check('Legacy profile selection blocked',401,call('/session',body={'actor':'Records'})[0])
    check('Staff cannot submit',403,call('/requests','Staff',{'document':TYPES[0]})[0])
    check('Anonymous blocked',401,call('/dashboard')[0])
    check('Empty owner queue',[],call('/dashboard','Student A')[1]['requests'])
    check('Invalid document',400,call('/requests','Student A',{'document':'Other'})[0])
    check('Missing description',400,call('/requests','Student A',{'document':TYPES[0]})[0])
    check('Payment reference validation',400,call('/requests','Student A',{'document':'Certified Copy','details':'Copy for application','payment':'invalid'})[0])
    for i,doc in enumerate((TYPES[0], 'Certified Copy'),1):
        response=call('/requests','Student A',{'document':doc,'details':'Needed for enrollment','payment':'DEMO-0042'})
        check('Submit '+doc,{'id':i,'status':'Submitted'},response[1])
        route=f'/requests/{i}/advance'
        check('Wrong decision maker',403,call(route,'Student A',{'from':'Submitted'})[0])
        check('Another student cannot advance',404,call(route,'Student B',{'from':'Submitted'})[0])
        steps=[('Staff','Payment review' if i==2 else 'Validated')]
        if i==2: steps.append(('Staff','Validated'))
        steps += [('Staff','Processing'),('Staff','Released'),('Student A','Acknowledged')]
        state='Submitted'
        for actor,target in steps:
            check(f'{doc} • {actor} advances {state}',target,call(route,actor,{'from':state})[1].get('status'))
            state=target
        check('Stale write blocked',409,call(route,'Staff',{'from':'Submitted'})[0])
    history=call('/dashboard','Staff')[1]['requests'][0]['history']
    check('Certified copy action history',['Student A','Staff','Staff','Staff','Staff','Student A'],[h['actor'] for h in history])
    check('Owner isolation',[],call('/dashboard','Student B')[1]['requests'])
    call('/requests','Student A',{'document':TYPES[0],'details':'Needed for scholarship'})
    import time
    now=int(time.time())+1
    with service.db() as db:
        db.execute("UPDATE jobs SET fault='transient' WHERE event_key='status:1:Submitted'")
        db.execute("UPDATE jobs SET fault='permanent' WHERE event_key='status:2:Submitted'")
    service.tick(now)
    # Reopen the same database to simulate a worker restart between attempts.
    restarted=Service(service.path)
    restarted.tick(now+4)
    with service.db() as db:
        check('Early retry suppressed',1,db.execute("SELECT attempts FROM jobs WHERE event_key='status:1:Submitted'").fetchone()[0])
    restarted.tick(now+5)
    restarted.tick(now+15)
    restarted.tick(now+2*DAY)
    restarted.tick(now+2*DAY)
    with service.db() as db:
        def scalar(sql,*params): return db.execute(sql,params).fetchone()[0]
        for key,n,state in [('status:1:Submitted',2,'delivered'),('status:2:Submitted',3,'manual_review'),('status:3:Submitted',1,'delivered')]:
            actual=list(db.execute('SELECT attempts,state FROM jobs WHERE event_key=?',(key,)).fetchone())
            check(key,[n,state],actual)
        for kind in ['aging','escalation']:
            check(kind+' once for stalled request',1,scalar('SELECT count(*) FROM jobs WHERE kind=?',kind))
        check('Daily summaries on two scanned dates',2,scalar("SELECT count(*) FROM jobs WHERE kind='summary'"))
        check('Summary counts active requests',True,all('1 pending' in r[0] for r in db.execute("SELECT message FROM jobs WHERE kind='summary'")))
        check('Failed delivery excluded from inbox',0,scalar("SELECT count(*) FROM inbox JOIN jobs ON jobs.id=inbox.job WHERE jobs.state='manual_review'"))
    dashboard=call('/dashboard','Staff')[1]
    check('Routed to staff queue',1,len(dashboard['manual']))
    job=dashboard['manual'][0]['id']
    check('Student cannot resolve',403,call(f'/jobs/{job}/resolve','Student A',{})[0])
    check('Staff completes offline follow-up','resolved',call(f'/jobs/{job}/resolve','Staff',{})[1].get('state'))
    with service.db() as db:
        with (out/'automation.jsonl').open('w', encoding='utf-8') as f:
            for r in db.execute('SELECT * FROM audit ORDER BY id'):
                print(json.dumps({'build':BUILD,**dict(r)}),file=f)
    route='/requests/3/'
    check('Staff must explain return',400,call(route+'return','Staff',{'from':'Submitted','note':''})[0])
    check('Staff returns request','Returned',call(route+'return','Staff',{'from':'Submitted','note':'Choose the certified copy.'})[1]['status'])
    check('Ownership enforced on correction',404,call(route+'resubmit','Student B',{'from':'Returned','document':TYPES[0]})[0])
    check('Corrected reference validated',400,call(route+'resubmit','Student A',{'from':'Returned','document':'Certified Copy','details':'Needed for scholarship'})[0])
    check('Same ID after correction',{'id':3,'status':'Submitted'},call(route+'resubmit','Student A',{'from':'Returned','document':'Certified Copy','details':'Corrected request details','payment':'DEMO-1212'})[1])
    check('Corrected reference visible to staff','DEMO-1212',call('/dashboard','Staff')[1]['requests'][0]['payment'])
    check('Corrected details visible to staff','Corrected request details',call('/dashboard','Staff')[1]['requests'][0]['details'])
    extra=call('/requests','Student A',{'document':'Certificate of Grades (COG)','details':'Grades for scholarship'})
    check('COG submitted',200,extra[0])
    check('COG visible to staff','Grades for scholarship',call('/dashboard','Staff')[1]['requests'][0]['details'])
    check('COG visible in student tracker','Certificate of Grades (COG)',call('/dashboard','Student A')[1]['requests'][0]['document'])
    check('Custom request accepted',200,call('/requests','Student A',{'document':'Other (describe below)','details':'Please prepare a course completion letter.'})[0])
    service.tick(int(time.time())+2*DAY+1)
    check('New request notification reaches staff',True,
          any('New request #5' in m for m in call('/dashboard','Staff')[1]['inbox']))
    check('Escalations reach combined staff inbox',True,any('escalation' in m for m in call('/dashboard','Staff')[1]['inbox']))
    check('Logout revokes token',200,call('/logout','Staff',{})[0])
    check('Old token denied',401,call('/dashboard','Staff')[0])
    http.shutdown()
    http.server_close()
report={'build':BUILD,'run_utc':datetime.now(timezone.utc).isoformat(),'environment':platform.platform(),
        'python':platform.python_version(),'server_sha256':hashlib.sha256((root/'backend/server.py').read_bytes()).hexdigest(),
        'conditions':'Loopback HTTP; temporary SQLite; controlled profiles; worker clock advanced intentionally for deterministic retry/aging tests.',
        'tests':results}
(out/'http-results.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(f'{len(results)} checks passed; wrote {out}')
