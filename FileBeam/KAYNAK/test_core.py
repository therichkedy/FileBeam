# -*- coding: utf-8 -*-
"""FileBeam çekirdek testi: gönderen ve alıcıyı aynı makinede thread olarak çalıştırır."""
import hashlib
import os
import queue
import shutil
import sys
import tempfile
import threading
import time

sys.path.insert(0, r"C:\Users\theri\FileBeam")
import filebeam as fb


class Cap:
    def __init__(self):
        self.msgs = []
        self.lock = threading.Lock()
        self.code = None

    def put(self, m):
        with self.lock:
            self.msgs.append(m)
            if m.get("type") == "code":
                self.code = m["code"]

    def has_error(self):
        return [m for m in self.msgs if m.get("type") == "error"]

    def has_done(self):
        return [m for m in self.msgs if m.get("type") == "done"]

    def last_status(self):
        st = [m for m in self.msgs if m.get("type") in ("status", "error", "done")]
        return st[-1] if st else None


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def mk_files(src):
    names = []
    rnd = os.urandom(2 * 1024 * 1024 + 12345)
    p1 = os.path.join(src, "random.bin")
    open(p1, "wb").write(rnd); names.append(p1)
    p2 = os.path.join(src, "zeros.dat")
    open(p2, "wb").write(b"\0" * (3 * 1024 * 1024)); names.append(p2)
    p3 = os.path.join(src, "empty.txt")
    open(p3, "wb").write(b""); names.append(p3)
    p4 = os.path.join(src, "text.txt")
    open(p4, "w", encoding="utf-8").write("Merhaba dünya! " * 50000); names.append(p4)
    p5 = os.path.join(src, "one_byte.bin")
    open(p5, "wb").write(b"\x7f"); names.append(p5)
    p6 = os.path.join(src, "edge.bin")
    open(p6, "wb").write(os.urandom(fb.CHUNK_SIZE)); names.append(p6)
    p7 = os.path.join(src, "edge2.bin")
    open(p7, "wb").write(os.urandom(fb.CHUNK_SIZE + 1)); names.append(p7)
    return names


def scenario(name, pw_send, pw_recv, code_fix=None, streams=4):
    src = tempfile.mkdtemp(prefix="fb_src_")
    dst = tempfile.mkdtemp(prefix="fb_dst_")
    paths = mk_files(src)
    port = fb.pick_free_port()
    sui, rui = Cap(), Cap()

    sess_s, sess_r = fb.Session(), fb.Session()
    gate_holder = {}

    def get_code():
        # gönderenin ürettiği kodu al
        for _ in range(300):
            if sui.code is not None:
                break
            time.sleep(0.05)
        c = sui.code
        if code_fix:
            return code_fix
        return c

    ts = threading.Thread(target=fb.run_sender,
                          args=(paths, port, pw_send, streams, sui, sess_s, False), daemon=True)
    tr = threading.Thread(target=fb.run_receiver,
                          args=("127.0.0.1", port, pw_recv, dst, rui, sess_r, get_code), daemon=True)
    ts.start()
    time.sleep(0.4)
    tr.start()
    ts.join(60)
    tr.join(60)

    ok = True
    print(f"\n=== {name} ===")
    print("sender last:", sui.last_status())
    print("recv   last:", rui.last_status())
    se = sui.has_error(); re_ = rui.has_error()
    if se or re_:
        print("SENDER ERRORS:", se)
        print("RECV ERRORS:", re_)
        ok = False
    if not se and not re_:
        for p in paths:
            q = os.path.join(dst, os.path.basename(p))
            if not os.path.exists(q):
                print("MISSING", q); ok = False; continue
            a, b = sha_file(p), sha_file(q)
            if a != b:
                print("SHA MISMATCH", p); ok = False
        print("files in dst:", os.listdir(dst))
    shutil.rmtree(src, ignore_errors=True)
    shutil.rmtree(dst, ignore_errors=True)
    print("RESULT:", "OK" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    r1 = scenario("dogru sifre + dogru kod", "ABCD-EFGH-2345", "abcd efgh 2345")
    r2 = scenario("yanlis sifre", "ABCD-EFGH-2345", "ZZZZ-ZZZZ-ZZZZ")
    r3 = scenario("yanlis kod", "ABCD-EFGH-2345", "ABCD-EFGH-2345", code_fix="000000")
    # 1 akis
    r4 = scenario("tek akis", "ABCD-EFGH-2345", "ABCD-EFGH-2345", streams=1)
    print("\nALL:", r1 and (not r2) and (not r3) and r4)
