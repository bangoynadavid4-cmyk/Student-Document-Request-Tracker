#!/usr/bin/env python3
"""Module 17 evidence runner: reruns technical regression and performance suites."""
import json, subprocess, sys, time, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVID = ROOT.parent / '2_Evidence_Files' / 'module17'
EVID.mkdir(parents=True, exist_ok=True)
commands = [
    ('Module 15 API hardening', [sys.executable, 'module15_verify.py']),
    ('Module 14 secure exchange', [sys.executable, 'module14/verify_m14.py']),
    ('Module 16 performance and recovery', [sys.executable, 'module16_verify.py']),
    ('Secret scan', [sys.executable, 'module14/scan_secrets.py', '.', str(EVID/'secret-scan.txt')]),
]
records=[]
for label, cmd in commands:
    started=time.time()
    p=subprocess.run(cmd,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    out=p.stdout
    (EVID/(label.lower().replace(' ','-')+'.txt')).write_text(out,encoding='utf-8')
    records.append({'check':label,'exit_code':p.returncode,'passed':p.returncode==0,'duration_seconds':round(time.time()-started,3),'log':label.lower().replace(' ','-')+'.txt'})
    if p.returncode:
        print(out)
# Evidence presence/integrity checks
checks=[]
for rel in ['../3_Documentation/openapi.yaml','../3_Documentation/uat-plan.csv','../3_Documentation/architecture-decision-record.md','../3_Documentation/technical-evaluation-matrix.csv','../3_Documentation/handover-checklist.md']:
    p=(ROOT/rel).resolve(); checks.append({'artifact':str(p.relative_to(ROOT.parent)),'exists':p.is_file(),'bytes':p.stat().st_size if p.is_file() else 0})
result={'module':'17','build':'P2-SA7-v2','timestamp_local':time.strftime('%Y-%m-%d %H:%M:%S'), 'environment':'Python loopback + temporary SQLite + fictional accounts; Flutter browser not executed','commands':records,'documentation_checks':checks,'passed':sum(x['passed'] for x in records),'failed':sum(not x['passed'] for x in records),'limitations':['No authorized stakeholder was available; UAT approval remains unsigned.','Flutter SDK/browser automation unavailable; responsive and keyboard checks pending.','Historical Week 13 screenshots are reference exhibits, not fresh Module 17 browser captures.','Module 16 performance numbers are local microbenchmarks, not production capacity evidence.']}
(EVID/'module17-verification.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
with (EVID/'module17-verification.txt').open('w') as f:
    f.write('MODULE 17 VERIFICATION SUMMARY\n'+json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
sys.exit(0 if result['failed']==0 and all(x['exists'] for x in checks) else 1)
