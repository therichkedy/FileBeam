# -*- coding: utf-8 -*-
"""Uçtan uca GUI testi: thread gönderen + gerçek App (alıcı, kod girişi GUI'den)."""
import os, sys, time, tempfile, threading, tkinter as tk, hashlib
sys.path.insert(0, r"C:\Users\theri\FileBeam")
import filebeam as fb


class Cap:
    def __init__(self):
        self.msgs = []
        self.code = None
    def put(self, m):
        self.msgs.append(m)
        if m.get("type") == "code":
            self.code = m["code"]


src = tempfile.mkdtemp(); dst = tempfile.mkdtemp()
p1 = os.path.join(src, "veri.bin"); open(p1, "wb").write(os.urandom(5 * 1024 * 1024))
p2 = os.path.join(src, "notlar.txt"); open(p2, "w").write("merhaba " * 20000)
port = fb.pick_free_port()

sui = Cap(); ssess = fb.Session()
ts = threading.Thread(target=fb.run_sender, args=([p1, p2], port, "KJHG-2345-PQRS", 4, sui, ssess, False), daemon=True)
ts.start()
time.sleep(0.5)

root = tk.Tk()
app = fb.App(root)
app._go_recv()
app.recv_host.insert(0, "127.0.0.1")
app.recv_port.insert(0, str(port))
app.recv_pw.insert(0, "kjhg-2345-pqrs")
app.recv_dir_var.set(dst)
t0 = time.time()
app._start_recv()

entered = {"done": False}
def pump(cond=lambda: False, timeout=40.0, d=0.02):
    while time.time() - t0 < timeout:
        root.update()
        if not entered["done"] and app.recv_code_entry.cget("state") == "normal" and sui.code:
            app.recv_code_entry.insert(0, sui.code)
            app._submit_code()
            entered["done"] = True
        if cond():
            return True
        time.sleep(d)
    return False

ok = pump(lambda: "Tamamlandı" in app.recv_status_lbl.cget("text"), timeout=60)
print("recv status:", app.recv_status_lbl.cget("text"), "ok:", ok)
print("recv pct:", app.recv_pct_lbl.cget("text"))
print("recv log tail:", app.recv_log.get("1.0", "end").strip().splitlines()[-3:])
ts.join(10)
print("sender last:", [m for m in sui.msgs if m.get("type") in ("done", "error")][-1:])
for p in (p1, p2):
    q = os.path.join(dst, os.path.basename(p))
    same = os.path.exists(q) and hashlib.sha256(open(p, "rb").read()).hexdigest() == hashlib.sha256(open(q, "rb").read()).hexdigest()
    print(os.path.basename(p), "identical:", same)
print("btn state:", app.recv_btn.cget("state"), "stop:", app.recv_stop_btn.cget("state"),
      "code state:", app.recv_code_entry.cget("state"))
root.destroy()
print("E2E RECV GUI DONE")
