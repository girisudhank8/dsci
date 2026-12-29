"""Throwaway, localhost only: does one handshake tell you what a TLS endpoint accepts?"""
import subprocess as sp, tempfile, os, time, re, socket, shutil
from concurrent.futures import ThreadPoolExecutor
d=tempfile.mkdtemp(); key,crt=d+"/k.pem",d+"/c.pem"
sp.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",crt,"-days","2","-subj","/CN=localhost"],check=True,capture_output=True)
PROBE=["X25519MLKEM768","X25519","P-256","P-384"]
CASES={"A hybrid + classical fallback":"X25519MLKEM768:X25519:P-256","B hybrid only":"X25519MLKEM768","C classical terminator before PQ-ready code":"X25519:P-256"}
def free():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
def shake(port,g=None):
    r=sp.run(["openssl","s_client","-connect",f"127.0.0.1:{port}","-tls1_3"]+(["-groups",g] if g else []),input=b"Q\n",capture_output=True,timeout=8)
    o=(r.stdout+r.stderr).decode(errors="replace")
    if not re.search(r"Cipher is TLS_",o): return None
    m=re.search(r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key): *([^\n]+)",o); return m.group(1).strip() if m else "ok"
def case(it):
    name,groups=it; p=free()
    srv=sp.Popen(["openssl","s_server","-accept",f"127.0.0.1:{p}","-key",key,"-cert",crt,"-tls1_3","-groups",groups,"-www"],stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    time.sleep(1)
    try: return f"{name}\n  config        : {groups}\n  modern client : {shake(p)}\n  older client  : {shake(p,'X25519')}\n  enumeration   : {[g for g in PROBE if shake(p,g)]}"
    finally: srv.kill()
with ThreadPoolExecutor(3) as ex: print("\n".join(ex.map(case,CASES.items())))
shutil.rmtree(d)
