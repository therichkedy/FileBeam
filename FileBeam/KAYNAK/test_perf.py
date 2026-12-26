# -*- coding: utf-8 -*-
"""Büyük dosya performans + bütünlük testi."""
import hashlib, os, shutil, sys, tempfile, threading, time
sys.path.insert(0, r"C:\Users\theri\FileBeam")
import filebeam as fb


class Cap:
    def __init__(self):
        self.msgs = []; self.lock = threading.Lock(); self.code = None
    def put(self, m):
        with self.lock:
            self.msgs.append(m)
            if m.get("type") == "code": self.code = m["code"]


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(4 << 20)
            if not b: break
            h.update(b)
    return h.hexdigest()


src = tempfile.mkdtemp(prefix="fbb_src_")
dst = tempfile.mkdtemp(prefix="fbb_dst_")
big = os.path.join(src, "big_random.bin")
with open(big, "wb") as f:
    for _ in range(60):
        f.write(os.urandom(2 * 1024 * 1024))   # 120 MB rastgele
comp = os.path.join(src, "big_text.txt")
with open(comp, "wb") as f:
    f.write(b"abcdefghij" * 5_000_000)  # 50 MB, cok sikisir
paths = [big, comp]
total = os.path.getsize(big) + os.path.getsize(comp)
port = fb.pick_free_port()
sui, rui = Cap(), Cap()
s_sess, r_sess = fb.Session(), fb.Session()
gate = {"code": None}

def ask():
    while sui.code is None:
        time.sleep(0.05)
    return sui.code

t0 = time.time()
ts = threading.Thread(target=fb.run_sender, args=(paths, port, "TEST-PASS-1234", 4, sui, s_sess, False), daemon=True)
tr = threading.Thread(target=fb.run_receiver, args=("127.0.0.1", port, "TEST-PASS-1234", dst, rui, r_sess, ask), daemon=True)
ts.start(); time.sleep(0.3); tr.start()
ts.join(300); tr.join(300)
el = time.time() - t0
print("elapsed %.2fs  total %.1f MB  -> %.1f MB/s" % (el, total/1e6, total/1e6/el))
print("sender:", sui.msgs[-1])
print("recv:", rui.msgs[-1])
ok = True
for p in paths:
    q = os.path.join(dst, os.path.basename(p))
    if not os.path.exists(q) or sha(p) != sha(q):
        ok = False; print("MISMATCH", p)
print("OK" if ok else "FAIL")
shutil.rmtree(src, ignore_errors=True); shutil.rmtree(dst, ignore_errors=True)
