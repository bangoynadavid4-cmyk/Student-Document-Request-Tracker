#!/usr/bin/env python3
"""Module 16 controlled workload, reliability and recovery verification."""
import concurrent.futures, json, os, statistics, tempfile, threading, time, urllib.request, urllib.error
from pathlib import Path
from http.server import ThreadingHTTPServer
from backend import server

ROOT=Path(__file__).resolve().parent
OUT=ROOT.parent/'2_Evidence_Files'/'module16'
OUT.mkdir(parents=True,exist_ok=True)

def percentile(xs,p):
    ys=sorted(xs)
    if not ys: return None
    k=(len(ys)-1)*p/100
    lo=int(k); hi=min(lo+1,len(ys)-1)
    return round(ys[lo]+(ys[hi]-ys[lo])*(k-lo),2)

def http_json(url, token=None, method='GET', body=None, timeout=8):
    data=None if body is None else json.dumps(body).encode()
    headers={}
    if token: headers['Authorization']='Bearer '+token
    if body is not None: headers['Content-Type']='application/json'
    req=urllib.request.Request(url,data=data,headers=headers,method=method)
    started=time.perf_counter()
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            raw=r.read(); status=r.status
    except urllib.error.HTTPError as e:
        raw=e.read(); status=e.code
    elapsed=(time.perf_counter()-started)*1000
    return status,json.loads(raw or b'{}'),elapsed

def main():
    report={'build':server.BUILD,'environment':'Python loopback HTTP + temporary SQLite; fictional data only', 'scenarios':[], 'reliability':{}, 'notes':[]}
    with tempfile.TemporaryDirectory(prefix='m16_') as td:
        svc=server.Service(str(Path(td)/'module16.sqlite'))
        svc.add_account('student','Student A','student','StudentPass123')
        svc.add_account('staff','Staff','staff','StaffPass123')
        token=svc.api('POST','/session',{'username':'student','password':'StudentPass123'},'',int(time.time()))['token']
        httpd=ThreadingHTTPServer(('127.0.0.1',0),server.handler(svc))
        httpd.daemon_threads=True
        th=threading.Thread(target=httpd.serve_forever,daemon=True); th.start()
        base=f'http://127.0.0.1:{httpd.server_port}'
        # Warm-up: 10 health + dashboard calls are excluded from measured sample.
        for _ in range(5): http_json(base+'/health')
        for _ in range(5): http_json(base+'/dashboard',token)
        def one(_):
            try:
                status,data,ms=http_json(base+'/dashboard',token)
                return {'status':status,'ms':ms,'ok':status==200 and 'requests' in data}
            except Exception as e:
                return {'status':0,'ms':None,'ok':False,'error':type(e).__name__}
        for label,workers,n in [('baseline',1,30),('ordinary-office',5,60),('peak-deadline',10,100)]:
            start=time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                rows=list(pool.map(one,range(n)))
            wall=time.perf_counter()-start
            lat=[x['ms'] for x in rows if x['ms'] is not None]
            successes=sum(x['ok'] for x in rows)
            errors=n-successes
            report['scenarios'].append({'name':label,'requests':n,'concurrency':workers,'successes':successes,'errors':errors,
                'error_rate_pct':round(errors/n*100,2),'elapsed_seconds':round(wall,3),
                'throughput_req_per_sec':round(n/wall,2),'latency_ms':{'min':round(min(lat),2) if lat else None,
                'median':percentile(lat,50),'p95':percentile(lat,95),'p99':percentile(lat,99),'max':round(max(lat),2) if lat else None}})
        # Health/readiness behavior: service is reachable while server is up.
        s,health,_=http_json(base+'/health')
        report['reliability']['health_before_fault']={'status':s,'build':health.get('build'),'pass':s==200}
        # Controlled outage: stop local listener; no production dependency involved.
        httpd.shutdown(); httpd.server_close(); th.join(timeout=2)
        try:
            http_json(base+'/health',timeout=1)
            outage_detected=False
        except Exception as e:
            outage_detected=True; outage_error=type(e).__name__
        report['reliability']['controlled_outage']={'unavailable_detected':outage_detected,'exception':outage_error if outage_detected else None}
        # Recovery: restart listener against same service/database and verify health + authenticated path.
        httpd2=ThreadingHTTPServer(('127.0.0.1',httpd.server_address[1]),server.handler(svc))
        th2=threading.Thread(target=httpd2.serve_forever,daemon=True); th2.start()
        s2,h2,_=http_json(base+'/health')
        sd,dd,_=http_json(base+'/dashboard',token)
        report['reliability']['recovery']={'health_status':s2,'build':h2.get('build'),'dashboard_status':sd,
            'pass':s2==200 and sd==200}
        httpd2.shutdown(); httpd2.server_close(); th2.join(timeout=2)
    report['acceptance']={'all_workload_requests_successful':all(x['errors']==0 for x in report['scenarios']),
        'recovery_passed':report['reliability']['recovery']['pass'],
        'health_passed':report['reliability']['health_before_fault']['pass'],
        'scope':'Controlled non-production prototype only; no production capacity claim.'}
    (OUT/'workload-results.json').write_text(json.dumps(report,indent=2))
    import csv
    with (OUT/'workload-results.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['name','requests','concurrency','successes','errors','error_rate_pct','elapsed_seconds','throughput_req_per_sec','min_ms','median_ms','p95_ms','p99_ms','max_ms'])
        w.writeheader()
        for x in report['scenarios']:
            l=x['latency_ms']; w.writerow({**{k:x[k] for k in ['name','requests','concurrency','successes','errors','error_rate_pct','elapsed_seconds','throughput_req_per_sec']},
                'min_ms':l['min'],'median_ms':l['median'],'p95_ms':l['p95'],'p99_ms':l['p99'],'max_ms':l['max']})
    print(json.dumps(report,indent=2))
    if not report['acceptance']['recovery_passed'] or not report['acceptance']['health_passed'] or any(x['errors'] for x in report['scenarios']): raise SystemExit(1)
if __name__=='__main__': main()
