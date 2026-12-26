# -*- coding: utf-8 -*-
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

for nstreams in (2, 4, 6, 8):
    src=tempfile.mkdtemp(); dst=tempfile.mkdtemp()
    p=os.path.join(src,"big.bin")
    with open(p,"wb") as f:
        for _ in range(60): f.write(os.urandom(2*1024*1024))
    size=os.path.getsize(p); port=fb.pick_free_port()
    sui,rui=Cap(),Cap(); ss,rs=fb.Session(),fb.Session()
    def ask():
        while sui.code is None: time.sleep(0.02)
        return sui.code
    t0=time.time()
    ts=threading.Thread(target=fb.run_sender,args=([p],port,"TEST-PASS-1234",nstreams,sui,ss,False),daemon=True)
    tr=threading.Thread(target=fb.run_receiver,args=("127.0.0.1",port,"TEST-PASS-1234",dst,rui,rs,ask),daemon=True)
    ts.start(); time.sleep(0.2); tr.start(); ts.join(200); tr.join(200)
    el=time.time()-t0
    ok = hashlib.sha256(open(p,"rb").read()).hexdigest()==hashlib.sha256(open(os.path.join(dst,"big.bin"),"rb").read()).hexdigest()
    print(f"streams={nstreams}: {size/1e6:.0f} MB in {el:.2f}s -> {size/1e6/el:.1f} MB/s  ok={ok}")
    shutil.rmtree(src,ignore_errors=True); shutil.rmtree(dst,ignore_errors=True)
