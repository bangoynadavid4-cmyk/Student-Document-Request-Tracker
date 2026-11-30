#!/usr/bin/env python3
"""Module 15 integration/security checks; all data and server state are temporary."""
import json, tempfile, threading, urllib.request, urllib.error
from pathlib import Path
from http.server import ThreadingHTTPServer
from backend import server

def check(name, fn):
    try:
        detail = fn()
        return {"test": name, "result": "PASS", "detail": str(detail)}
    except Exception as exc:
        return {"test": name, "result": "FAIL", "detail": f"{type(exc).__name__}: {exc}"}

def main():
    results=[]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        svc=server.Service(str(Path(tmp)/"tracker.sqlite"))
        svc.add_account("student","Student A","student","StudentPass123")
        svc.add_account("staff","Staff","staff","StaffPass123")
        login=svc.api("POST","/session",{"username":"student","password":"StudentPass123"},"",1000)
        st=login["token"]
        staff=svc.api("POST","/session",{"username":"staff","password":"StaffPass123"},"",1000)["token"]
        def api(method,path,body,token=st):
            return svc.api(method,path,body,token,1001)
        def create():
            r=api("POST","/requests",{"document":"Certificate of Enrollment","payment":"","details":"Fictional integration test"})
            assert r["status"]=="Submitted" and r["id"]==1
            return r
        results.append(check("T01 health endpoint",lambda: svc.api("GET","/health",{},"",1000)["build"]))
        results.append(check("T02 valid student login",lambda: bool(st)))
        results.append(check("T03 invalid bearer token rejected",lambda: expect_problem(lambda: api("GET","/dashboard",{}, "bad"),401)))
        results.append(check("T04 valid request submission",create))
        results.append(check("T05 malformed request rejected",lambda: expect_problem(lambda: api("POST","/requests",{"document":"bogus","payment":"","details":"x"}),400)))
        results.append(check("T06 staff cannot submit student request",lambda: expect_problem(lambda: api("POST","/requests",{"document":"Certificate of Enrollment","payment":"","details":"x"},staff),403)))
        results.append(check("T07 student cannot resolve staff job",lambda: expect_problem(lambda: api("POST","/jobs/1/resolve",{},st),403)))
        results.append(check("T08 unknown route not found",lambda: expect_problem(lambda: api("GET","/not-a-route",{}),404)))
        results.append(check("T09 stale status transition conflict",lambda: expect_problem(lambda: api("POST","/requests/1/advance",{"from":"Returned"}),409)))
        results.append(check("T10 student dashboard is scoped",lambda: assert_owner(api("GET","/dashboard",{})["requests"],"Student A")))
        # Deliberate duplicate probe: current contract has no idempotency key; document result as a known defect.
        def duplicate_probe():
            api("POST","/requests",{"document":"Certificate of Enrollment","payment":"","details":"same client retry"})
            api("POST","/requests",{"document":"Certificate of Enrollment","payment":"","details":"same client retry"})
            return "two submissions accepted; idempotency is not implemented"
        results.append(check("T11 duplicate submission probe (expected finding)",duplicate_probe))
        # HTTP transport checks against a temporary loopback listener.
        httpd=ThreadingHTTPServer(("127.0.0.1",0),server.handler(svc))
        th=threading.Thread(target=httpd.serve_forever,daemon=True); th.start()
        base=f"http://127.0.0.1:{httpd.server_port}"
        def request(path, data=None, headers=None, method=None):
            req=urllib.request.Request(base+path,data=data,headers=headers or {},method=method)
            try:
                with urllib.request.urlopen(req,timeout=3) as r: return r.status,dict(r.headers),r.read()
            except urllib.error.HTTPError as e: return e.code,dict(e.headers),e.read()
        def headers_check():
            status,h,_=request("/health")
            assert status==200 and h.get("X-Content-Type-Options")=="nosniff" and h.get("Cache-Control")=="no-store" and h.get("X-Frame-Options")=="DENY" and "Content-Security-Policy" in h
            return "security headers present"
        results.append(check("T12 security response headers",headers_check))
        results.append(check("T13 unsupported origin blocked",lambda: expect_http(request("/health",headers={"Origin":"https://evil.example"}),403)))
        results.append(check("T14 non-JSON POST blocked",lambda: expect_http(request("/session",b"{}",{"Content-Type":"text/plain"}, "POST"),415)))
        results.append(check("T15 malformed JSON bounded",lambda: expect_http(request("/session",b"{",{"Content-Type":"application/json"}, "POST"),400)))
        results.append(check("T16 oversized request blocked",lambda: expect_http(request("/session",b"x"*8193,{"Content-Type":"application/json"}, "POST"),413)))
        def method_check():
            status,h,_=request("/health",method="PUT")
            assert status==405 and h.get("Allow")=="GET, POST, OPTIONS"
            return "HTTP 405 with explicit Allow header"
        results.append(check("T17 unsupported HTTP method rejected",method_check))
        httpd.shutdown(); httpd.server_close()
    print(json.dumps({"build":"P2-SA7-v2 + Module15 hardening","results":results,
                      "passed":sum(x["result"]=="PASS" for x in results),
                      "failed":sum(x["result"]=="FAIL" for x in results)},indent=2))
    if any(x["result"]=="FAIL" for x in results): raise SystemExit(1)

def expect_problem(fn,status):
    try: fn()
    except server.Problem as e:
        assert e.status==status,(e.status,status); return f"HTTP {status}"
    raise AssertionError(f"expected HTTP {status}")
def assert_owner(rows,owner):
    assert all(x["owner"]==owner for x in rows); return f"{len(rows)} rows scoped to {owner}"
def expect_http(result,status):
    assert result[0]==status,(result[0],status); return f"HTTP {status}"
if __name__=="__main__": main()
