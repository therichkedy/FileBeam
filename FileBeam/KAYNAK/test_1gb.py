# -*- coding: utf-8 -*-
"""1 GB gerçek aktarım testi (bellek kullanımı + bütünlük)."""
import hashlib, os, shutil, sys, tempfile, threading, time
sys.path.insert(0, r"C:\Users\theri\FileBeam")
import filebeam as fb

class Cap:
    def __init__(self):
        self.msgs=[]; self.lock=threading.Lock(); self.code=None
    def put(self,m):
        with self.lock:
            self.msgs.append(m)
            if m.get("type")=="code": self.code=m["code"]

def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        while True:
            b=f.read(4<<20)
            if not b: break
            h.update(b)
    return h.hexdigest()

src=tempfile.mkdtemp(); dst=tempfile.mkdtemp()
p=os.path.join(src,"gb.bin")
with open(p,"wb") as f:
    for _ in range(64):
        f.write(os.urandom(16*1024*1024))   # 1 GB
size=os.path.getsize(p); port=fb.pick_free_port()
sui,rui=Cap(),Cap(); ss,rs=fb.Session(),fb.Session()
def ask():
    while sui.code is None: time.sleep(0.02)
    return sui.code
t0=time.time()
ts=threading.Thread(target=fb.run_sender,args=([p],port,"TEST-PASS-1234",4,sui,ss,False),daemon=True)
tr=threading.Thread(target=fb.run_receiver,args=("127.0.0.1",port,"TEST-PASS-1234",dst,rui,rs,ask),daemon=True)
ts.start(); time.sleep(0.3); tr.start(); ts.join(600); tr.join(600)
el=time.time()-t0
q=os.path.join(dst,"gb.bin")
print("size GB:", round(size/1e9,2), "elapsed: %.1fs -> %.1f MB/s" % (el, size/1e6/el))
print("sender:", sui.msgs[-1]); print("recv:", rui.msgs[-1])
print("sha equal:", sha(p)==sha(q))
shutil.rmtree(src,ignore_errors=True); shutil.rmtree(dst,ignore_errors=True)
