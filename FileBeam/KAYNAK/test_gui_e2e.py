# -*- coding: utf-8 -*-
"""Uçtan uca GUI testi: gerçek App (gönderen) + thread alıcı (kod ana thread'den okunur)."""
import os, sys, time, tempfile, threading, tkinter as tk, hashlib
sys.path.insert(0, r"C:\Users\theri\FileBeam")
import filebeam as fb


class Cap:
    def __init__(self):
        self.msgs = []
    def put(self, m):
        self.msgs.append(m)


root = tk.Tk()
app = fb.App(root)

holder = {"code": None}
ev = threading.Event()

def pump(cond=lambda: False, timeout=20.0, d=0.02):
    t0 = time.time()
    while time.time() - t0 < timeout:
        root.update()
        if holder["code"] is None:
            txt = app.code_lbl.cget("text").replace(" ", "")
            if txt.isdigit() and len(txt) == 6:
                holder["code"] = txt
                ev.set()
        if cond():
            return True
        time.sleep(d)
    return False


def ask():
    ev.wait(20)
    return holder["code"]

pump(timeout=0.3)

src = tempfile.mkdtemp(); dst = tempfile.mkdtemp()
p1 = os.path.join(src, "a.bin"); open(p1, "wb").write(os.urandom(3 * 1024 * 1024))
p2 = os.path.join(src, "b.txt"); open(p2, "w").write("x" * 100000)

app._go_send(); pump(timeout=0.2)
app.send_paths = [p1, p2]; app._refresh_file_list()
app.streams_var.set("3")
app._start_send()

pump(lambda: app.send_port_lbl.cget("text") != "—", timeout=5)
port = int(app.send_port_lbl.cget("text"))
print("port:", port)

rui = Cap(); rsess = fb.Session()
pw = app.send_pw_var.get()
print("pw on screen:", pw)
tr = threading.Thread(target=fb.run_receiver, args=("127.0.0.1", port, pw, dst, rui, rsess, ask), daemon=True)
tr.start()

ok = pump(lambda: "Tamamlandı" in app.send_status_lbl.cget("text"), timeout=60)
print("send status:", app.send_status_lbl.cget("text"), "ok:", ok)
print("send pct:", app.send_pct_lbl.cget("text"), "bar:", app.send_bar.cget("value"))
print("send log tail:", app.send_log.get("1.0", "end").strip().splitlines()[-2:])
tr.join(10)
print("recv last:", [m for m in rui.msgs if m.get("type") in ("done", "error")][-1:])
for p in (p1, p2):
    q = os.path.join(dst, os.path.basename(p))
    same = os.path.exists(q) and hashlib.sha256(open(p, "rb").read()).hexdigest() == hashlib.sha256(open(q, "rb").read()).hexdigest()
    print(os.path.basename(p), "identical:", same)
print("btn state:", app.send_btn.cget("state"), "stop:", app.send_stop_btn.cget("state"))
root.destroy()
print("E2E GUI DONE")
