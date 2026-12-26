# -*- coding: utf-8 -*-
"""
FileBeam 1.0 - İki bilgisayar arasında şifreli, çift doğrulamalı büyük dosya aktarımı.

Güvenlik:
  * AES-256-GCM (her yön ve her akış için ayrı anahtar, sayaç tabanlı nonce)
  * scrypt ile parola tabanlı anahtar türetme (bellek-sert, 32 MB)
  * Karşılıklı HMAC-SHA256 kimlik doğrulama (el sıkışma)
  * 6 haneli görsel doğrulama kodu (ikinci doğrulama, ekrandan okunarak girilir)
  * Alıcıda SHA-256 bütünlük özeti

Hız:
  * 1 MiB parça (chunk) boyutu
  * Çoklu paralel TCP akışı (1-8, varsayılan 4)
  * Parça bazlı hızlı zlib sıkıştırma (sıkıştırılamayan veri ham gider)
  * TCP_NODELAY + büyük soket tamponları
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import json
import os
import queue
import random
import re
import shutil
import socket
import struct
import sys
import threading
import time
import unicodedata
import zlib

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # cryptography kurulu değil
    AESGCM = None

# --------------------------------------------------------------------------- #
# Sabitler
# --------------------------------------------------------------------------- #
ICON_B64 = "iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAYAAABccqhmAAAJHklEQVR4nO3d240URxSAYUAkgMQjTqXjcgiOq1NxIFjzsAIJj+bSdTmX73u0LHamus7f1bPL8vnb9x8/PwEtfdn9AoB9BAAaEwBoTACgMQGAxgQAGhMAaEwAoDEBgMYEABoTAGhMAKAxAYDGBAAaEwBoTACgMQGAxgQAGhMAaOzr7hfAHMff/w7/M89//hr+Z7LXZ78UNK8ZQ/4ucchJABKINOivEobYBCCgzAP/iCDEIgBBVB76e8RgPwHYpOPAPyII6wnAYgb/MSFYRwAWMPTvE4O5BGAigz+OEMwhAIMZ+vnEYBwBGMTgrycE1wnARQZ/PyF4nwC8yeDHIwSvE4AXGfz4hOB5AlB48EcOQvf3X5UAJN/8ETa59clLABJt7AjD/ixrl4MABN7AmQb+EesZkwAE26iVhv4eaxyHAATYmB2G/h5rvpcAbNqEnYf+HtdhvfYBWL3pDP5jrsk6rQOwaqMZ+ve5RnO1DIBNlY9rNke7AKzYSO7487h+Y7UKwOzNY/DXcS3HaBOAmRvG4O/jul7T4t8GtEnqmhnfI8BPg85W+gRg8HtxvV9XNgCzNoPjfnyuffNHABugt1mRPgo+EpQLgOHnRgQaPgLMGH5H/vzsiwYnABeZlRE/ijwOlAiA4ecRESj6CDB6+B3567Nnip0ARjH8PbjORQIwsuQ2RS/df2V6+gAYfq46RSBnAAw/o5zNI5AuAIaf0c7GEUgVAMPPLGfTCKQKwCg+8MO+SBaAUVU1/KzYH0eSU0CKABh+VjobRSB8AAw/O5xNIhA+ACM49mPfJAzAiHoafnbvnyPwKSBsAAw/UZyFIxA2AEDTALj7E81Z9BQQLgCGn6jOghEIF4CrfOiH/ZU0ANHqCNX3eZgAOPrHWt9ImzSas9CjQJgAXOXo/3izPbvpXv3/Ozon/puE7QJwdaNVuRgr1vbRWr/6/3d2Xtx3EdY2RACY494GG/XfyW97ANz996zr1ZMBNU4B2wPAeLOe9XdvVor9wyDu/vHW9Bk+c6mzl9OeAGzCfXdoJ4E6+3FbAGyi3Ovp+tVYz5QngKy1rbZ5RCD/vtwSABunzlru/vqVHBvWMt0JIGNlqw9flNcRwZlsf6YLADGHLtrrIWgArmyUbHXtNmxRX9dq54V9unoNnQCSiT5k0V8fGwPg7r9v/VbK8jpnynIKcAJIIttQZXu9XQlAAlmHKevr7mRZABz/169bBNlff/XHACeAwKoMT5X3UdGSALj7r12ziKq9nyqnACeAgKoOS9X3lZkABFN9SKq/v2xCB6DbT/51GY4u7zPDPp4egG4X+13d1qnb+426TqFPAF10HYau7zuSsAGIfGwaqfsQdHn/Z9D9PDUAXS7uu6yPddi9T8KeAKrLNPwr7l6Z1qOSkAGIelzq/Ku7RaDmvg4ZgMoyDv/sP/d3TgJFAuBC7lmT2UMqArX2jhPAIhWGf+XXcQNZI1wAIj4nXVVp+Fd+vYoROIPt73ABqKbi8K/8uhUjEIkATFR5+Fd+fRGYRwAm6TD8H0QgrykB6F7sTsP/QQRy7qtQJ4Bom/odHYf/gwjku36hApBd5+H/IAK5CMAghv8XEchDAAYw/H8SgRwE4CLDf58IxCcAFxj+x0SgWQC6fAvQ8D9PBOLuuzAngOifbv/O8L9OBGLu9zAByMLwv08E4hGAFxj+60QgFgF4kuEfRwTiEIAnGP7xRCAGAXjA8M8jAvsJQIPfsReZ9d1LAIr/lt0MrO8+AlD49+xnYn33EIANm9TwW98oBGDx8Bp+6xuJACwcYsNvfaMRgDe9OsyG3/pGJAAXPDvUht/6RiUAFz0absNvfSMTgAHuDbnhH8P6ziMAkzap4R/L+s4hABM2qeGfw/qOJwCDGf65rG/RAHT5XYIQab8PD4BCwzyj5yvMCQBYTwCgMQGAxgQAGhMAaCxUAKJ8awS67PMpAfCtQMgxV6FOAMBaAgCNCQA0Fi4AkT4gger7O1wAgAIB8J0AiD9PTgDQWMgARHtOgqr7OmQAgAIB8DkAxJ6jsCeAiMclqLafwwYAKBAAjwEQd35CnwCiHpugyj4OHQBgLgGAxr5Ef46JfHyCmft3xednTgDQ2LIAOAXQzRH87n/jBACNCQA0tjQAHgPo4khw/L9xAoDGlgfAKYDqjiR3/xsnAGgsXQD8YBCRHcl+cG1LAPwNQYgxF+lOABkrSw9Hwn25LQBOAbB/HlKeALLWlrqOpPvxS+bqZV10ajku7sOdp+G0JwCgQACcAsjsSHz3DxEAoHkAnALI6Eh+9w8TgBF8IIj9ljgAI2ooAqxwDPjuU4S7f6gARFoU6LLPQwVgBKcA7K/EAfAoQFRHoaN/2ADciADRHAWHP2wAgOYBcAogiqPo3T90AG5EgN2OwsN/8/VTk4sY+SLM0vE9j3Q0+NumoU8AIzdxh4vJOMeg/RI9wuEDcCMCrHQ0Gf40AbgRAVY4Gg1/qgCM5HEA+yJhAEZWVQSYtR+y3P3TBeBGBBjtaDr8KQNwIwKMcjQe/rQBuBEBrjqaD3/qANyIAO8y/AUCMJoPBntwnX/5/O37j5+fkptxQbMe6bjPPil6ApgxrO4StRj+wgG4EQHuMfzFHwFW3Lk9EuRjLzQ6AcweVI8EuRj+pgG4EYHeDH/jR4BVd22PBPG43q8rHYAPNkZtru/7Sj4CrLxb+2xgL8N/TYsTwKph9Viwjms5RqsArLpjC8E8rt9Y7QKw8tguBOO4ZnO0DMAHmyo+12iu1gHY8SGeU8Fjrsk67QOw65N8IfiT67CeAAT4ll7nGFjzvQQg2Pf1O8TAGschAEE3abUYWM+YBCD4ps0aBGuXgwAk3MzRomB98hKAApv8nu6/NTlCHKMTgAaD0I3Bf54AvEkI4jH4rxOAi4RgP4P/PgEYRAjWM/jXCcBgQjCfwR9HACYSg3EM/RwCsIAQvM/gzyUAi4nBY4Z+HQHYRAj+ZPDXE4AgOgbBwO8nAAFVjoGhj0UAEsgcBAMfmwAkFikMBj0nAShqRhwMeT0CAI21+LcBgf8nANCYAEBjAgCNCQA0JgDQmABAYwIAjQkANCYA0JgAQGMCAI0JADQmANCYAEBjAgCNCQA0JgDwqa//ABNPVYcfwpxvAAAAAElFTkSuQmCC"
APP_NAME = "FileBeam"
APP_VERSION = "1.0"
MAGIC_CONTROL = b"FB1"
MAGIC_STREAM = b"FB2"
CHUNK_SIZE = 1024 * 1024          # 1 MiB
MAX_FRAME = 80 * 1024 * 1024
DEFAULT_STREAMS = 4
MAX_STREAMS = 8
KDF_N = 2 ** 15                    # scrypt n (CPU/mem maliyeti ~ 100 ms)
HANDSHAKE_TIMEOUT = 25
READ_TIMEOUT = 180
PW_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # 0/O/1/I yok

# UI renkleri (koyu tema)
BG = "#11141c"
CARD = "#1a1f2b"
CARD2 = "#232a3a"
FG = "#e8ecf5"
MUTED = "#8b93a7"
ACCENT = "#4f8cff"
ACCENT_D = "#3568c4"
GREEN = "#2ecc71"
RED = "#ff5d5d"
GOLD = "#f5c542"


# --------------------------------------------------------------------------- #
# Hatalar
# --------------------------------------------------------------------------- #
class ProtocolError(Exception):
    pass


class AuthError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Küçük yardımcılar
# --------------------------------------------------------------------------- #
def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        r = sock.recv_into(view[got:], n - got)
        if r == 0:
            raise ConnectionError("Bağlantı karşı tarafta kapandı")
        got += r
    return bytes(buf)


def hmac256(key: bytes, *parts: bytes) -> bytes:
    h = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        h.update(p)
    return h.digest()


def normalize_password(pw: str) -> bytes:
    pw = unicodedata.normalize("NFKC", pw).strip().upper()
    pw = re.sub(r"[\s\-]", "", pw)
    return pw.encode("utf-8")


def derive_master(password: str, salt: bytes) -> bytes:
    """Paroladan 32 baytlık ana anahtar türetir (scrypt)."""
    return hashlib.scrypt(normalize_password(password), salt=salt,
                          n=KDF_N, r=8, p=1, dklen=32, maxmem=128 * 1024 * 1024)


def generate_password() -> str:
    raw = "".join(random.SystemRandom().choice(PW_ALPHABET) for _ in range(12))
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"


def human_bytes(n: float) -> str:
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
    return f"{n:.1f} TB"


def fmt_time(sec: float) -> str:
    if sec < 0 or sec != sec:  # NaN
        return "--:--"
    sec = int(sec)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def sanitize_name(name: str) -> str:
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name).strip(" .")
    return name or "dosya"


def unique_path(dirpath: str, name: str) -> str:
    base, ext = os.path.splitext(name)
    p = os.path.join(dirpath, name)
    i = 1
    while os.path.exists(p):
        p = os.path.join(dirpath, f"{base} ({i}){ext}")
        i += 1
    return p


def tune_socket(s: socket.socket) -> None:
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass


def local_ip() -> str:
    """LAN IP'sini bulur (dışarıya gerçek paket gönderilmez)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def get_public_ip(timeout: float = 4.0):
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org", timeout=timeout) as r:
            ip = r.read().decode("ascii", "ignore").strip()
            return ip if re.fullmatch(r"[0-9a-fA-F:.]+", ip) else None
    except Exception:
        return None


def pick_free_port() -> int:
    for _ in range(100):
        p = random.randint(40000, 65000)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    return 50000


# --------------------------------------------------------------------------- #
# İsteğe bağlı UPnP (IGD) port yönlendirme - farklı ağlar için
# --------------------------------------------------------------------------- #
def upnp_add_port(port: int, local: str, desc: str = "FileBeam") -> bool:
    """Router'da TCP port yönlendirmesi dener. Başarısız olursa False."""
    try:
        import urllib.request

        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 2\r\n'
               "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        locs = []
        try:
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.time() + 2.5
            while time.time() < deadline and len(locs) < 4:
                try:
                    data, _ = s.recvfrom(4096)
                except socket.timeout:
                    break
                text = data.decode("utf-8", "ignore")
                m = re.search(r"(?im)^location:\s*(\S+)", text)
                if m and m.group(1) not in locs:
                    locs.append(m.group(1))
        finally:
            s.close()

        for loc in locs:
            try:
                xml = urllib.request.urlopen(loc, timeout=3).read().decode("utf-8", "ignore")
                m = re.search(
                    r"<serviceType>urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:1</serviceType>.*?"
                    r"<controlURL>(.*?)</controlURL>", xml, re.S)
                if not m:
                    continue
                ctrl = m.group(1).strip()
                if ctrl.startswith("http"):
                    url = ctrl
                else:
                    base = re.match(r"(https?://[^/]+)", loc).group(1)
                    url = base + ("" if ctrl.startswith("/") else "/") + ctrl
                soaptype = "WANIPConnection:1"
                if "PPP" in xml.split("Connection:1")[0][-80:]:
                    soaptype = "WANPPPConnection:1"
                body = (
                    '<?xml version="1.0"?>'
                    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:{soaptype}">'
                    f"<NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol>"
                    f"<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local}</NewInternalClient>"
                    "<NewEnabled>1</NewEnabled>"
                    f"<NewPortMappingDescription>{desc}</NewPortMappingDescription>"
                    "<NewLeaseDuration>28800</NewLeaseDuration>"
                    "</u:AddPortMapping></s:Body></s:Envelope>"
                ).encode()
                req = urllib.request.Request(url, data=body, method="POST")
                req.add_header("Content-Type", 'text/xml; charset="utf-8"')
                req.add_header("SOAPAction",
                               f'"urn:schemas-upnp-org:service:{soaptype}#AddPortMapping"')
                urllib.request.urlopen(req, timeout=4).read()
                return True
            except Exception:
                continue
    except Exception:
        pass
    return False


# --------------------------------------------------------------------------- #
# Şifreli kanal (AES-256-GCM, sayaç nonce)
# --------------------------------------------------------------------------- #
class Channel:
    __slots__ = ("sock", "send_aead", "recv_aead", "send_ctr", "recv_ctr", "lock")

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes):
        self.sock = sock
        self.send_aead = AESGCM(send_key)
        self.recv_aead = AESGCM(recv_key)
        self.send_ctr = 0
        self.recv_ctr = 0
        self.lock = threading.Lock()

    def send_bytes(self, data: bytes) -> None:
        with self.lock:
            nonce = self.send_ctr.to_bytes(12, "big")
            ct = self.send_aead.encrypt(nonce, data, None)
            self.send_ctr += 1
            self.sock.sendall(struct.pack(">I", len(ct)))
            self.sock.sendall(ct)

    def recv_bytes(self) -> bytes:
        n = struct.unpack(">I", recv_exact(self.sock, 4))[0]
        if n < 16 or n > MAX_FRAME:
            raise ProtocolError("Geçersiz çerçeve boyutu")
        ct = recv_exact(self.sock, n)
        nonce = self.recv_ctr.to_bytes(12, "big")
        try:
            pt = self.recv_aead.decrypt(nonce, ct, None)
        except Exception as exc:
            raise ProtocolError("Şifre çözme doğrulaması başarısız (bozuk veya kurcalanmış veri)") from exc
        self.recv_ctr += 1
        return pt

    def send_json(self, obj) -> None:
        self.send_bytes(json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    def recv_json(self):
        return json.loads(self.recv_bytes().decode("utf-8"))


# --------------------------------------------------------------------------- #
# El sıkışma (handshake)
# --------------------------------------------------------------------------- #
def server_handshake(sock: socket.socket, password: str):
    """Gönderen tarafı. (Channel, dogrulama_kodu, K) döndürür."""
    salt = os.urandom(16)
    sn = os.urandom(32)
    sock.sendall(salt + sn)
    cn = recv_exact(sock, 32)
    proof = recv_exact(sock, 32)
    K = derive_master(password, salt)
    expected = hmac256(K, b"client", salt, sn, cn)
    if not hmac.compare_digest(expected, proof):
        try:
            sock.sendall(b"\x00")
        except OSError:
            pass
        time.sleep(1.2)   # kaba kuvvet denemelerini yavaşlat
        raise AuthError("Şifre hatalı")
    sock.sendall(b"\x01" + hmac256(K, b"server", salt, sn, cn))
    k_c2s = hmac256(K, b"c2s", salt, sn, cn)
    k_s2c = hmac256(K, b"s2c", salt, sn, cn)
    code = "%06d" % (int.from_bytes(hmac256(K, b"code", salt, sn, cn)[:8], "big") % 1000000)
    return Channel(sock, k_s2c, k_c2s), code, K


def client_handshake(sock: socket.socket, password: str):
    """Alıcı tarafı. (Channel, dogrulama_kodu, K) döndürür."""
    sock.sendall(MAGIC_CONTROL)
    salt = recv_exact(sock, 16)
    sn = recv_exact(sock, 32)
    cn = os.urandom(32)
    K = derive_master(password, salt)
    sock.sendall(cn + hmac256(K, b"client", salt, sn, cn))
    ok = recv_exact(sock, 1)
    if ok != b"\x01":
        raise AuthError("Şifre hatalı")
    if not hmac.compare_digest(recv_exact(sock, 32), hmac256(K, b"server", salt, sn, cn)):
        raise AuthError("Karşı taraf doğrulanamadı")
    k_c2s = hmac256(K, b"c2s", salt, sn, cn)
    k_s2c = hmac256(K, b"s2c", salt, sn, cn)
    code = "%06d" % (int.from_bytes(hmac256(K, b"code", salt, sn, cn)[:8], "big") % 1000000)
    return Channel(sock, k_c2s, k_s2c), code, K


# --------------------------------------------------------------------------- #
# Oturum (iptal edilebilir soket takibi)
# --------------------------------------------------------------------------- #
class Session:
    def __init__(self):
        self.stop = threading.Event()
        self.socks = []
        self.lock = threading.Lock()

    def add(self, s: socket.socket) -> socket.socket:
        with self.lock:
            self.socks.append(s)
        return s

    def kill(self) -> None:
        self.stop.set()
        with self.lock:
            for s in self.socks:
                try:
                    s.close()
                except OSError:
                    pass


def _chunk_layout(files):
    """files: [(ad, yol, boyut)] -> (cum, total_chunks)"""
    cum = [0]
    for _, _, sz in files:
        cum.append(cum[-1] + (sz + CHUNK_SIZE - 1) // CHUNK_SIZE)
    return cum, cum[-1]


def _locate(cum, g):
    fi = bisect.bisect_right(cum, g) - 1
    off = (g - cum[fi]) * CHUNK_SIZE
    return fi, off


# --------------------------------------------------------------------------- #
# GÖNDEREN iş parçacığı
# --------------------------------------------------------------------------- #
def run_sender(paths, port: int, password: str, streams: int, ui, sess: Session,
               use_upnp: bool = True) -> None:
    srv = None
    try:
        if not password:
            raise AuthError("Şifre boş olamaz")
        files = []
        for p in paths:
            ap = os.path.abspath(p)
            if not os.path.isfile(ap):
                raise RuntimeError(f"Sadece dosyalar seçilebilir: {p}")
            files.append((os.path.basename(ap), ap, os.path.getsize(ap)))
        if not files:
            raise RuntimeError("Dosya seçilmedi")
        total = sum(f[2] for f in files)
        cum, total_chunks = _chunk_layout(files)
        streams = max(1, min(int(streams), MAX_STREAMS, max(1, total_chunks)))

        srv = sess.add(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(16)
        srv.settimeout(0.4)

        lip = local_ip()
        ui.put({"type": "lan", "text": f"{lip}:{port}"})
        ui.put({"type": "status", "text": f"{port} portu dinleniyor, alıcı bekleniyor…"})

        def net_info():
            pip = get_public_ip()
            if pip and pip != lip:
                ui.put({"type": "public", "text": f"{pip}:{port}"})
            if use_upnp:
                ok = upnp_add_port(port, lip)
                ui.put({"type": "upnp", "ok": ok, "port": port})

        threading.Thread(target=net_info, daemon=True).start()

        # 1) Kontrol bağlantısını kabul et
        while True:
            if sess.stop.is_set():
                return
            try:
                conn, addr = srv.accept()
                break
            except socket.timeout:
                continue
        sess.add(conn)
        tune_socket(conn)
        conn.settimeout(HANDSHAKE_TIMEOUT)
        if recv_exact(conn, 3) != MAGIC_CONTROL:
            raise ProtocolError("Beklenmeyen istemci bağlantısı")
        ui.put({"type": "status", "text": "Alıcı bağlandı, kimlik doğrulanıyor…"})
        ch, code, K = server_handshake(conn, password)

        # 2) Çift doğrulama: alıcının ekrandaki kodu yazması
        ui.put({"type": "code", "code": code})
        ui.put({"type": "status",
                "text": "Doğrulama kodu bekleniyor (alıcı, ekrandaki kodu giriyor)…"})
        conn.settimeout(300)
        msg = ch.recv_json()
        if msg.get("type") != "confirm" or msg.get("code") != code:
            try:
                ch.send_json({"type": "error", "text": "Doğrulama kodu eşleşmedi"})
            except OSError:
                pass
            raise AuthError("Doğrulama kodu eşleşmedi")
        ch.send_json({"type": "confirmed"})
        ui.put({"type": "status", "text": "Kimlik doğrulandı ✓  Dosya teklifi gönderiliyor…"})

        # 3) Teklif
        token = os.urandom(16)
        ch.send_json({
            "type": "offer",
            "files": [{"name": n, "size": s} for n, _, s in files],
            "streams": streams,
            "token": token.hex(),
            "chunk": CHUNK_SIZE,
        })
        conn.settimeout(90)
        reply = ch.recv_json()
        if reply.get("type") != "accept":
            raise ProtocolError("Alıcı aktarımı reddetti: " + str(reply.get("reason", "")))

        # 4) Paralel veri akışlarını kabul et
        chans = [ch]
        while len(chans) < streams:
            if sess.stop.is_set():
                return
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            sess.add(c)
            tune_socket(c)
            c.settimeout(HANDSHAKE_TIMEOUT)
            try:
                if recv_exact(c, 3) != MAGIC_STREAM:
                    c.close()
                    continue
                idx = recv_exact(c, 1)[0]
                tok = recv_exact(c, 16)
                if tok != token or idx != len(chans) or idx >= streams:
                    c.close()
                    continue
                cn = recv_exact(c, 32)
                sn = os.urandom(32)
                base = hmac256(K, b"stream", token, bytes([idx]))
                c.sendall(sn + hmac256(K, b"streamsrv", base, cn, sn))
                if not hmac.compare_digest(recv_exact(c, 32), hmac256(K, b"streamcli", base, cn, sn)):
                    raise ProtocolError("Veri akışı doğrulanamadı")
                chans.append(Channel(c, hmac256(base, b"s2c"), hmac256(base, b"c2s")))
            except (OSError, ProtocolError, ConnectionError):
                try:
                    c.close()
                except OSError:
                    pass
                if sess.stop.is_set():
                    return
                raise
        for c in chans:
            c.sock.settimeout(READ_TIMEOUT)
        ui.put({"type": "status", "text": f"{len(chans)} akış hazır, aktarım başlıyor…"})

        # 5) Paralel gönderim
        sent = 0
        sent_lock = threading.Lock()
        t0 = time.time()
        last_push = [0.0]
        errors = []

        def push_progress(force=False):
            now = time.time()
            if not force and now - last_push[0] < 0.15:
                return
            last_push[0] = now
            el = max(now - t0, 1e-6)
            with sent_lock:
                done = sent
            speed = done / el
            eta = (total - done) / speed if speed > 0 else 0
            ui.put({"type": "progress", "done": done, "total": total, "speed": speed, "eta": eta})

        def send_stream(i, chn):
            nonlocal sent
            handles = {}
            g = i
            try:
                while g < total_chunks:
                    if sess.stop.is_set():
                        return
                    fi, off = _locate(cum, g)
                    ln = min(CHUNK_SIZE, files[fi][2] - off)
                    fh = handles.get(fi)
                    if fh is None:
                        fh = open(files[fi][1], "rb")
                        handles[fi] = fh
                    fh.seek(off)
                    data = fh.read(ln)
                    if len(data) != ln:
                        raise RuntimeError("Dosya okuma sırasında değişti")
                    if ln >= 256:
                        # Ucuz ön test: ilk 64 KiB sıkışmıyorsa bloğun tamamı için uğraşma
                        probe = data[:65536]
                        if len(probe) >= 256 and len(zlib.compress(probe, 1)) >= len(probe) - 16:
                            payload = b"\x00" + struct.pack(">I", ln) + data
                        else:
                            comp = zlib.compress(data, 1)
                            if len(comp) < ln - 32:
                                payload = b"\x01" + struct.pack(">I", ln) + comp
                            else:
                                payload = b"\x00" + struct.pack(">I", ln) + data
                    else:
                        payload = b"\x00" + struct.pack(">I", ln) + data
                    chn.send_bytes(payload)
                    with sent_lock:
                        sent += ln
                    push_progress()
                    g += streams
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
                sess.stop.set()
            finally:
                for h in handles.values():
                    try:
                        h.close()
                    except OSError:
                        pass

        threads = [threading.Thread(target=send_stream, args=(i, chans[i]), daemon=True)
                   for i in range(len(chans))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if sess.stop.is_set() and errors:
            raise errors[0]
        if sess.stop.is_set():
            ui.put({"type": "status", "text": "Durduruldu"})
            return
        push_progress(force=True)

        # 6) Alıcıdan bütünlük raporu
        conn.settimeout(READ_TIMEOUT)
        result = ch.recv_json()
        elapsed = max(time.time() - t0, 1e-6)
        if result.get("type") == "done":
            lines = []
            for f in result.get("files", []):
                lines.append(f"  ✓ {f.get('name')}  {human_bytes(f.get('size', 0))}  "
                             f"sha256:{str(f.get('sha256', ''))[:16]}…")
            ui.put({"type": "log", "text": "\n".join(lines)})
            ui.put({"type": "done",
                    "text": f"Aktarım tamamlandı • {human_bytes(total)} • "
                            f"{human_bytes(total / elapsed)}/sn • {fmt_time(elapsed)}"})
            ui.put({"type": "status", "text": "Tamamlandı ✓"})
        else:
            raise ProtocolError("Alıcıdan beklenmeyen yanıt")

    except AuthError as exc:
        ui.put({"type": "error", "text": str(exc)})
    except (OSError, ConnectionError) as exc:
        if sess.stop.is_set():
            ui.put({"type": "status", "text": "Durduruldu"})
        else:
            ui.put({"type": "error", "text": f"Bağlantı hatası: {exc}"})
    except Exception as exc:  # noqa: BLE001
        if not sess.stop.is_set():
            ui.put({"type": "error", "text": str(exc)})
    finally:
        try:
            if srv is not None:
                srv.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# ALICI iş parçacığı
# --------------------------------------------------------------------------- #
def run_receiver(host: str, port: int, password: str, save_dir: str, ui, sess: Session,
                 get_code) -> None:
    sock = None
    chans = []
    try:
        if not password:
            raise AuthError("Şifre boş olamaz")
        if not os.path.isdir(save_dir):
            os.makedirs(save_dir, exist_ok=True)
        sock = sess.add(socket.create_connection((host, port), timeout=15))
        tune_socket(sock)
        sock.settimeout(HANDSHAKE_TIMEOUT)
        ui.put({"type": "status", "text": "Sunucuya bağlanıldı, anahtar türetiliyor…"})
        ch, code, K = client_handshake(sock, password)

        # Çift doğrulama: kullanıcı, gönderenin ekranındaki kodu girmeli
        ui.put({"type": "need_code"})
        ui.put({"type": "status",
                "text": "Gönderenin ekranındaki 6 haneli kodu girip Onayla'ya basın…"})
        entered = get_code()
        if entered is None:
            sess.kill()
            ui.put({"type": "status", "text": "Durduruldu"})
            return
        entered = entered.strip().replace(" ", "")
        ch.send_json({"type": "confirm", "code": entered})
        sock.settimeout(60)
        r = ch.recv_json()
        if r.get("type") != "confirmed":
            raise AuthError(r.get("text", "Doğrulama başarısız"))
        ui.put({"type": "status", "text": "Kimlik doğrulandı ✓  Dosya teklifi alınıyor…"})

        offer = ch.recv_json()
        if offer.get("type") != "offer":
            raise ProtocolError("Beklenmeyen teklif")
        files = offer.get("files", [])
        streams = int(offer.get("streams", 1))
        token = bytes.fromhex(offer.get("token", ""))
        chunk = int(offer.get("chunk", CHUNK_SIZE))
        if chunk != CHUNK_SIZE or not files or streams < 1 or streams > MAX_STREAMS:
            raise ProtocolError("Geçersiz teklif")
        total = sum(int(f["size"]) for f in files)

        free = shutil.disk_usage(save_dir).free
        if free < total:
            ch.send_json({"type": "reject", "reason": "Alıcıda yeterli disk alanı yok"})
            raise RuntimeError("Yeterli disk alanı yok")

        # Hedef dosyaları oluştur (önceden boyutlandır)
        targets = []
        for f in files:
            nm = sanitize_name(f["name"])
            path = unique_path(save_dir, nm)
            with open(path, "wb") as fh:
                fh.truncate(int(f["size"]))
            targets.append({"name": nm, "path": path, "size": int(f["size"]),
                            "lock": threading.Lock()})
        ch.send_json({"type": "accept"})

        # Ek akışlar
        for idx in range(1, streams):
            s2 = sess.add(socket.create_connection((host, port), timeout=15))
            tune_socket(s2)
            s2.settimeout(HANDSHAKE_TIMEOUT)
            cn2 = os.urandom(32)
            s2.sendall(MAGIC_STREAM + bytes([idx]) + token + cn2)
            sn = recv_exact(s2, 32)
            proof = recv_exact(s2, 32)
            base = hmac256(K, b"stream", token, bytes([idx]))
            if not hmac.compare_digest(proof, hmac256(K, b"streamsrv", base, cn2, sn)):
                raise ProtocolError("Veri akışı doğrulanamadı")
            s2.sendall(hmac256(K, b"streamcli", base, cn2, sn))
            chans.append(Channel(s2, hmac256(base, b"c2s"), hmac256(base, b"s2c")))
        chans = [ch] + chans
        for c in chans:
            c.sock.settimeout(READ_TIMEOUT)

        ui.put({"type": "files", "files": [{"name": t["name"], "size": t["size"]} for t in targets]})
        ui.put({"type": "status", "text": f"{len(chans)} akışla alınıyor…"})

        # 5) Paralel alım
        cum, total_chunks = _chunk_layout([(t["name"], t["path"], t["size"]) for t in targets])
        got = 0
        got_lock = threading.Lock()
        t0 = time.time()
        last_push = [0.0]
        errors = []

        def push_progress(force=False):
            now = time.time()
            if not force and now - last_push[0] < 0.15:
                return
            last_push[0] = now
            el = max(now - t0, 1e-6)
            with got_lock:
                done = got
            speed = done / el
            eta = (total - done) / speed if speed > 0 else 0
            ui.put({"type": "progress", "done": done, "total": total, "speed": speed, "eta": eta})

        def recv_stream(i, chn):
            nonlocal got
            handles = {}
            g = i
            try:
                while g < total_chunks:
                    if sess.stop.is_set():
                        return
                    fi, off = _locate(cum, g)
                    ln = min(CHUNK_SIZE, targets[fi]["size"] - off)
                    payload = chn.recv_bytes()
                    if len(payload) < 5:
                        raise ProtocolError("Eksik çerçeve")
                    flag = payload[0]
                    raw_len = struct.unpack(">I", payload[1:5])[0]
                    body = payload[5:]
                    if raw_len != ln:
                        raise ProtocolError("Parça boyutu uyuşmuyor")
                    if flag == 1:
                        data = zlib.decompress(body)
                    elif flag == 0:
                        data = body
                    else:
                        raise ProtocolError("Bilinmeyen sıkıştırma bayrağı")
                    if len(data) != ln:
                        raise ProtocolError("Açılan parça boyutu hatalı")
                    fh = handles.get(fi)
                    if fh is None:
                        fh = open(targets[fi]["path"], "r+b")
                        handles[fi] = fh
                    if ln:
                        with targets[fi]["lock"]:
                            fh.seek(off)
                            fh.write(data)
                    with got_lock:
                        got += ln
                    push_progress()
                    g += streams
                for h in handles.values():
                    try:
                        h.flush()
                        os.fsync(h.fileno())
                    except OSError:
                        pass
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
                sess.stop.set()
            finally:
                for h in handles.values():
                    try:
                        h.close()
                    except OSError:
                        pass

        threads = [threading.Thread(target=recv_stream, args=(i, chans[i]), daemon=True)
                   for i in range(len(chans))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if sess.stop.is_set() and errors:
            raise errors[0]
        if sess.stop.is_set():
            ui.put({"type": "status", "text": "Durduruldu"})
            return
        push_progress(force=True)

        # 6) Bütünlük raporu
        report = []
        for t in targets:
            h = hashlib.sha256()
            with open(t["path"], "rb") as fh:
                while True:
                    b = fh.read(1024 * 1024)
                    if not b:
                        break
                    h.update(b)
            report.append({"name": t["name"], "size": t["size"], "sha256": h.hexdigest()})
        ch.send_json({"type": "done", "files": report})

        elapsed = max(time.time() - t0, 1e-6)
        for t in targets:
            ui.put({"type": "log", "text": f"  ✓ {t['path']}"})
        ui.put({"type": "saved", "dir": save_dir})
        ui.put({"type": "done",
                "text": f"Alım tamamlandı • {human_bytes(total)} • "
                        f"{human_bytes(total / elapsed)}/sn • {fmt_time(elapsed)}"})
        ui.put({"type": "status", "text": "Tamamlandı ✓"})

    except AuthError as exc:
        ui.put({"type": "error", "text": str(exc)})
    except (OSError, ConnectionError) as exc:
        if sess.stop.is_set():
            ui.put({"type": "status", "text": "Durduruldu"})
        else:
            ui.put({"type": "error", "text": f"Bağlantı hatası: {exc}"})
    except Exception as exc:  # noqa: BLE001
        if not sess.stop.is_set():
            ui.put({"type": "error", "text": str(exc)})
    finally:
        for c in chans:
            try:
                c.sock.close()
            except Exception:
                pass
        try:
            if sock is not None:
                sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Kod kapısı (alıcı tarafında kullanıcı girişini bekler)
# --------------------------------------------------------------------------- #
class CodeGate:
    def __init__(self):
        self.event = threading.Event()
        self.value = None

    def ask(self):
        self.event.clear()
        self.value = None
        self.event.wait(600)
        return self.value

    def submit(self, val):
        self.value = val
        self.event.set()

    def cancel(self):
        self.value = None
        self.event.set()


# --------------------------------------------------------------------------- #
# GRAFİKSEL ARAYÜZ
# --------------------------------------------------------------------------- #
def flat_btn(parent, text, command, bg=ACCENT, fg="white", size=11, bold=True,
             pad=(16, 10), width=None):
    b = tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                  activebackground=ACCENT_D if bg == ACCENT else bg,
                  activeforeground=fg, relief="flat", bd=0, cursor="hand2",
                  font=("Segoe UI", size, "bold" if bold else "normal"),
                  padx=pad[0], pady=pad[1], highlightthickness=0)
    if width:
        b.config(width=width)
    return b


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(f"{APP_NAME} {APP_VERSION} — Şifreli Dosya Aktarımı")
        root.geometry("980x700")
        root.minsize(900, 640)
        root.configure(bg=BG)

        try:
            if ICON_B64:
                img = tk.PhotoImage(data=ICON_B64)
                root.iconphoto(True, img)
                self._icon = img
        except Exception:
            pass

        self.q = queue.Queue()
        self.sess = None
        self.worker = None
        self.gate = CodeGate()
        self.password = generate_password()
        self.send_paths = []
        self.send_port = None
        self.mode = "home"
        self.save_dir = os.path.join(os.path.expanduser("~"), "Downloads", "FileBeam")
        self._closing = False

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("FB.Horizontal.TProgressbar", troughcolor=CARD2,
                        background=ACCENT, bordercolor=CARD2,
                        lightcolor=ACCENT, darkcolor=ACCENT, thickness=18)
        style.configure("TCombobox", fieldbackground=CARD2, background=CARD2, foreground=FG)

        self.container = tk.Frame(root, bg=BG)
        self.container.pack(fill="both", expand=True)

        self.frames = {"home": self._build_home(),
                       "send": self._build_send(),
                       "recv": self._build_recv()}
        self._show("home")
        self.root.after(60, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ #
    # Ortak yardımcılar
    # ------------------------------------------------------------------ #
    def _show(self, name: str):
        for f in self.frames.values():
            f.pack_forget()
        self.frames[name].pack(fill="both", expand=True)
        self.mode = name

    def _entry(self, parent, width=30, show=None):
        e = tk.Entry(parent, bg=CARD2, fg=FG, insertbackground=FG, relief="flat",
                     font=("Consolas", 11), width=width, bd=0,
                     highlightthickness=1, highlightbackground=CARD2,
                     highlightcolor=ACCENT)
        if show:
            e.config(show=show)
        return e

    def _label(self, parent, text, size=10, color=FG, bold=False, **kw):
        return tk.Label(parent, text=text, bg=kw.pop("bg", BG), fg=color,
                        font=("Segoe UI", size, "bold" if bold else "normal"), **kw)

    # ------------------------------------------------------------------ #
    # ANA EKRAN
    # ------------------------------------------------------------------ #
    def _build_home(self):
        f = tk.Frame(self.container, bg=BG)
        tk.Frame(f, bg=BG, height=50).pack()

        self._label(f, "FileBeam", size=44, color=FG, bold=True).pack()
        self._label(f, "Şifreli • Çift doğrulamalı • Çok akışlı büyük dosya aktarımı",
                    size=13, color=MUTED).pack(pady=(4, 36))

        row = tk.Frame(f, bg=BG)
        row.pack()

        card1 = tk.Frame(row, bg=CARD, padx=24, pady=24)
        card1.grid(row=0, column=0, padx=14)
        img1 = tk.Canvas(card1, width=64, height=64, bg=CARD, highlightthickness=0)
        img1.create_oval(4, 4, 60, 60, outline=ACCENT, width=2)
        img1.create_line(32, 46, 32, 20, fill=ACCENT, width=3)
        img1.create_line(32, 20, 20, 32, fill=ACCENT, width=3)
        img1.create_line(32, 20, 44, 32, fill=ACCENT, width=3)
        img1.pack(pady=(0, 12))
        self._label(card1, "Dosya Gönder", size=16, color=FG, bold=True, bg=CARD).pack()
        self._label(card1, "Dosyaları seç • port + şifre kendiliğinden oluşur\nAlıcıya şifreyi ver, ekrandaki kodu onaylat",
                    size=10, color=MUTED, bg=CARD, justify="center").pack(pady=(4, 14))
        flat_btn(card1, "📤  DOSYA GÖNDER", self._go_send, size=13, pad=(30, 14)).pack()

        card2 = tk.Frame(row, bg=CARD, padx=24, pady=24)
        card2.grid(row=0, column=1, padx=14)
        img2 = tk.Canvas(card2, width=64, height=64, bg=CARD, highlightthickness=0)
        img2.create_oval(4, 4, 60, 60, outline=GREEN, width=2)
        img2.create_line(32, 18, 32, 44, fill=GREEN, width=3)
        img2.create_line(32, 44, 20, 32, fill=GREEN, width=3)
        img2.create_line(32, 44, 44, 32, fill=GREEN, width=3)
        img2.pack(pady=(0, 12))
        self._label(card2, "Dosya Al", size=16, color=FG, bold=True, bg=CARD).pack()
        self._label(card2, "Gönderenin verdiği IP, port ve şifreyi gir\nEkrandaki kodu onayla, dosya hemen inmeye başlar",
                    size=10, color=MUTED, bg=CARD, justify="center").pack(pady=(4, 14))
        flat_btn(card2, "📥  DOSYA AL", self._go_recv, bg=GREEN, size=13, pad=(30, 14)).pack()

        self._label(f, "Güvenlik: AES-256-GCM · scrypt · HMAC-SHA256 · SHA-256 doğrulama        "
                       "Hız: 1 MiB parçalar · paralel akış · zlib sıkıştırma",
                    size=9, color=MUTED).pack(side="bottom", pady=18)
        return f

    def _go_send(self):
        if AESGCM is None:
            messagebox.showerror(APP_NAME, "cryptography kütüphanesi bulunamadı.\n"
                                           "Kurulum: pip install cryptography")
            return
        self._reset_send()
        self._show("send")

    def _go_recv(self):
        if AESGCM is None:
            messagebox.showerror(APP_NAME, "cryptography kütüphanesi bulunamadı.\n"
                                           "Kurulum: pip install cryptography")
            return
        self._reset_recv()
        self._show("recv")

    # ------------------------------------------------------------------ #
    # GÖNDER EKRANI
    # ------------------------------------------------------------------ #
    def _build_send(self):
        f = tk.Frame(self.container, bg=BG, padx=22, pady=16)

        head = tk.Frame(f, bg=BG)
        head.pack(fill="x")
        self._label(head, "📤  Dosya Gönder", size=20, bold=True).pack(side="left")
        flat_btn(head, "← Geri", self._back, bg=CARD2, size=10, pad=(14, 8)).pack(side="right")

        # Dosya listesi
        fl = tk.Frame(f, bg=CARD, padx=12, pady=10)
        fl.pack(fill="x", pady=(12, 10))
        top = tk.Frame(fl, bg=CARD)
        top.pack(fill="x")
        self._label(top, "Gönderilecek dosyalar", size=11, bold=True, bg=CARD).pack(side="left")
        flat_btn(top, "Listeyi Temizle", self._clear_files, bg=CARD2, size=9,
                 pad=(10, 5)).pack(side="right")
        flat_btn(top, "＋ Dosya Ekle", self._add_files, bg=CARD2, size=9,
                 pad=(10, 5)).pack(side="right", padx=(0, 6))

        lbox = tk.Frame(fl, bg=CARD)
        lbox.pack(fill="x", pady=(8, 0))
        self.send_list = tk.Listbox(lbox, bg=CARD2, fg=FG, height=6, relief="flat",
                                    font=("Consolas", 10), selectbackground=ACCENT,
                                    activestyle="none", highlightthickness=0)
        self.send_list.pack(side="left", fill="x", expand=True)
        sb = tk.Scrollbar(lbox, command=self.send_list.yview, bg=CARD2)
        sb.pack(side="right", fill="y")
        self.send_list.config(yscrollcommand=sb.set)
        self.send_total_lbl = self._label(fl, "Toplam: 0 B", size=10, color=MUTED, bg=CARD)
        self.send_total_lbl.pack(anchor="w", pady=(6, 0))

        # Ayarlar
        st = tk.Frame(f, bg=CARD, padx=12, pady=10)
        st.pack(fill="x", pady=(0, 10))
        row = tk.Frame(st, bg=CARD)
        row.pack(fill="x")
        self._label(row, "Şifre:", size=11, color=FG, bg=CARD).pack(side="left")
        self.send_pw_var = tk.StringVar(value=self.password)
        self.send_pw_entry = tk.Entry(row, textvariable=self.send_pw_var, bg=CARD2, fg=GOLD,
                                      relief="flat", font=("Consolas", 13, "bold"), width=20,
                                      insertbackground=FG, highlightthickness=1,
                                      highlightbackground=CARD2, highlightcolor=ACCENT)
        self.send_pw_entry.pack(side="left", padx=(8, 6))
        flat_btn(row, "⟳ Yeni Şifre", self._new_password, bg=CARD2, size=9,
                 pad=(10, 5)).pack(side="left")
        self._label(row, "  Bu şifreyi alıcıya iletin", size=9, color=MUTED, bg=CARD).pack(side="left")

        row2 = tk.Frame(st, bg=CARD)
        row2.pack(fill="x", pady=(8, 0))
        self._label(row2, "Paralel akış:", size=11, color=FG, bg=CARD).pack(side="left")
        self.streams_var = tk.StringVar(value=str(DEFAULT_STREAMS))
        tk.Spinbox(row2, from_=1, to=MAX_STREAMS, textvariable=self.streams_var, width=4,
                   bg=CARD2, fg=FG, relief="flat", buttonbackground=CARD2,
                   insertbackground=FG, font=("Consolas", 11)).pack(side="left", padx=(8, 14))
        self._label(row2, "(hız için 4-6 önerilir)", size=9, color=MUTED, bg=CARD).pack(side="left")
        self._label(row2, "   Port:", size=11, color=FG, bg=CARD).pack(side="left", padx=(10, 0))
        self.send_port_lbl = self._label(row2, "—", size=11, color=ACCENT, bg=CARD, bold=True)
        self.send_port_lbl.pack(side="left", padx=(6, 0))

        row3 = tk.Frame(st, bg=CARD)
        row3.pack(fill="x", pady=(8, 0))
        self._label(row3, "Bağlanılacak adres:", size=11, color=FG, bg=CARD).pack(side="left")
        self.send_addr_lbl = self._label(row3, "  (aktarım başlayınca gösterilir)", size=11,
                                         color=MUTED, bg=CARD)
        self.send_addr_lbl.pack(side="left")
        self.send_net_lbl = self._label(st, "", size=9, color=MUTED, bg=CARD, justify="left")
        self.send_net_lbl.pack(anchor="w", pady=(6, 0))

        # Butonlar
        brow = tk.Frame(f, bg=BG)
        brow.pack(fill="x")
        self.send_btn = flat_btn(brow, "🚀  Aktarımı Başlat", self._start_send, size=13, pad=(26, 12))
        self.send_btn.pack(side="left")
        self.send_stop_btn = flat_btn(brow, "■ Durdur", self._stop, bg=RED, size=11, pad=(18, 12))
        self.send_stop_btn.pack(side="left", padx=(10, 0))
        self.send_stop_btn.config(state="disabled")

        # Doğrulama kodu
        self.code_frame = tk.Frame(f, bg=CARD, padx=12, pady=10)
        self.code_frame.pack(fill="x", pady=(12, 0))
        self._label(self.code_frame, "Doğrulama kodu (alıcının ekranında göreceği kod):",
                    size=10, color=MUTED, bg=CARD).pack(anchor="w")
        self.code_lbl = tk.Label(self.code_frame, text="— — — — — —", bg=CARD, fg=GOLD,
                                 font=("Consolas", 34, "bold"))
        self.code_lbl.pack(anchor="w", pady=(2, 2))
        self._label(self.code_frame,
                    "Alıcı bu kodu kendi ekranında görüp girecek. Kodlar eşleşmezse aktarım başlamaz.",
                    size=9, color=MUTED, bg=CARD).pack(anchor="w")

        # İlerleme
        pf = tk.Frame(f, bg=BG)
        pf.pack(fill="x", pady=(12, 0))
        self.send_bar = ttk.Progressbar(pf, style="FB.Horizontal.TProgressbar",
                                        maximum=100, value=0)
        self.send_bar.pack(fill="x")
        prow = tk.Frame(pf, bg=BG)
        prow.pack(fill="x", pady=(4, 0))
        self.send_pct_lbl = self._label(prow, "%0", size=11, bold=True)
        self.send_pct_lbl.pack(side="left")
        self.send_speed_lbl = self._label(prow, "Hız: —", size=10, color=MUTED)
        self.send_speed_lbl.pack(side="left", padx=(18, 0))
        self.send_eta_lbl = self._label(prow, "Kalan: --:--", size=10, color=MUTED)
        self.send_eta_lbl.pack(side="right")

        self.send_status_lbl = self._label(f, "Hazır.", size=10, color=FG)
        self.send_status_lbl.pack(anchor="w", pady=(6, 0))

        self.send_log = tk.Text(f, bg=CARD, fg=FG, height=7, relief="flat",
                                font=("Consolas", 9), state="disabled", wrap="word",
                                highlightthickness=0)
        self.send_log.pack(fill="both", expand=True, pady=(6, 0))
        return f

    def _reset_send(self):
        self.send_paths = []
        self.send_list.delete(0, "end")
        self.send_total_lbl.config(text="Toplam: 0 B")
        self.send_pw_var.set(self.password)
        self.send_pw_entry.config(state="normal")
        self.code_lbl.config(text="— — — — — —")
        self.send_bar.config(value=0)
        self.send_pct_lbl.config(text="%0")
        self.send_speed_lbl.config(text="Hız: —")
        self.send_eta_lbl.config(text="Kalan: --:--")
        self.send_status_lbl.config(text="Hazır.", fg=FG)
        self.send_port_lbl.config(text="—")
        self.send_addr_lbl.config(text="  (aktarım başlayınca gösterilir)", fg=MUTED)
        self.send_net_lbl.config(text="")
        self.send_btn.config(state="normal", text="🚀  Aktarımı Başlat")
        self.send_stop_btn.config(state="disabled")
        self._send_log_clear()

    def _send_log_clear(self):
        self.send_log.config(state="normal")
        self.send_log.delete("1.0", "end")
        self.send_log.config(state="disabled")

    def _send_log(self, text):
        self.send_log.config(state="normal")
        self.send_log.insert("end", text.rstrip("\n") + "\n")
        self.send_log.see("end")
        self.send_log.config(state="disabled")

    def _add_files(self):
        ps = filedialog.askopenfilenames(title="Gönderilecek dosyaları seçin")
        for p in ps:
            if p and p not in self.send_paths:
                self.send_paths.append(p)
        self._refresh_file_list()

    def _clear_files(self):
        self.send_paths = []
        self._refresh_file_list()

    def _refresh_file_list(self):
        self.send_list.delete(0, "end")
        total = 0
        for p in self.send_paths:
            try:
                sz = os.path.getsize(p)
            except OSError:
                sz = 0
            total += sz
            self.send_list.insert("end", f"{human_bytes(sz):>10}   {os.path.basename(p)}")
        self.send_total_lbl.config(text=f"Toplam: {human_bytes(total)}  ({len(self.send_paths)} dosya)")

    def _new_password(self):
        if self.worker and self.worker.is_alive():
            return
        self.password = generate_password()
        self.send_pw_var.set(self.password)

    def _start_send(self):
        if self.worker and self.worker.is_alive():
            return
        if not self.send_paths:
            messagebox.showwarning(APP_NAME, "Önce en az bir dosya seçin.")
            return
        pw = self.send_pw_var.get().strip()
        if len(normalize_password(pw)) < 6:
            messagebox.showwarning(APP_NAME, "Şifre en az 6 karakter olmalı.")
            return
        try:
            streams = int(self.streams_var.get())
        except ValueError:
            streams = DEFAULT_STREAMS
        streams = max(1, min(MAX_STREAMS, streams))
        self.streams_var.set(str(streams))

        self.send_port = pick_free_port()
        self.send_port_lbl.config(text=str(self.send_port))
        self.code_lbl.config(text="— — — — — —")
        self.send_bar.config(value=0)
        self.send_pct_lbl.config(text="%0")
        self.send_speed_lbl.config(text="Hız: —")
        self.send_eta_lbl.config(text="Kalan: --:--")
        self._send_log_clear()
        self.send_btn.config(state="disabled")
        self.send_stop_btn.config(state="normal")
        self.send_pw_entry.config(state="disabled")

        self.sess = Session()
        self.worker = threading.Thread(
            target=run_sender,
            args=(list(self.send_paths), self.send_port, pw, streams,
                  self.q, self.sess, True),
            daemon=True)
        self.worker.start()

    # ------------------------------------------------------------------ #
    # AL EKRANI
    # ------------------------------------------------------------------ #
    def _build_recv(self):
        f = tk.Frame(self.container, bg=BG, padx=22, pady=16)

        head = tk.Frame(f, bg=BG)
        head.pack(fill="x")
        self._label(head, "📥  Dosya Al", size=20, bold=True).pack(side="left")
        flat_btn(head, "← Geri", self._back, bg=CARD2, size=10, pad=(14, 8)).pack(side="right")

        form = tk.Frame(f, bg=CARD, padx=12, pady=12)
        form.pack(fill="x", pady=(12, 10))

        r = tk.Frame(form, bg=CARD)
        r.pack(fill="x")
        self._label(r, "Gönderenin adresi (IP):", size=11, bg=CARD, width=22, anchor="w").pack(side="left")
        self.recv_host = self._entry(r, width=24)
        self.recv_host.pack(side="left", padx=(0, 12))
        self._label(r, "Port:", size=11, bg=CARD).pack(side="left")
        self.recv_port = self._entry(r, width=8)
        self.recv_port.pack(side="left", padx=(6, 0))

        r2 = tk.Frame(form, bg=CARD)
        r2.pack(fill="x", pady=(10, 0))
        self._label(r2, "Şifre:", size=11, bg=CARD, width=22, anchor="w").pack(side="left")
        self.recv_pw = self._entry(r2, width=24)
        self.recv_pw.pack(side="left")

        r3 = tk.Frame(form, bg=CARD)
        r3.pack(fill="x", pady=(10, 0))
        self._label(r3, "Kayıt klasörü:", size=11, bg=CARD, width=22, anchor="w").pack(side="left")
        self.recv_dir_var = tk.StringVar(value=self.save_dir)
        self.recv_dir_entry = self._entry(r3, width=40)
        self.recv_dir_entry.config(textvariable=self.recv_dir_var)
        self.recv_dir_entry.pack(side="left")
        flat_btn(r3, "Gözat…", self._browse_dir, bg=CARD2, size=9, pad=(10, 5)).pack(side="left", padx=(8, 0))

        brow = tk.Frame(f, bg=BG)
        brow.pack(fill="x")
        self.recv_btn = flat_btn(brow, "📥  Bağlan ve Dosya Al", self._start_recv, bg=GREEN,
                                 size=13, pad=(26, 12))
        self.recv_btn.pack(side="left")
        self.recv_stop_btn = flat_btn(brow, "■ Durdur", self._stop, bg=RED, size=11, pad=(18, 12))
        self.recv_stop_btn.pack(side="left", padx=(10, 0))
        self.recv_stop_btn.config(state="disabled")

        # Doğrulama kodu girişi
        self.recv_code_frame = tk.Frame(f, bg=CARD, padx=12, pady=10)
        self.recv_code_frame.pack(fill="x", pady=(12, 0))
        self._label(self.recv_code_frame,
                    "Gönderenin ekranında görünen 6 haneli doğrulama kodu:",
                    size=10, color=GOLD, bg=CARD, bold=True).pack(anchor="w")
        crow = tk.Frame(self.recv_code_frame, bg=CARD)
        crow.pack(fill="x", pady=(6, 0))
        self.recv_code_entry = tk.Entry(crow, bg=CARD2, fg=FG, relief="flat",
                                        font=("Consolas", 20, "bold"), width=12,
                                        insertbackground=FG, highlightthickness=1,
                                        highlightbackground=CARD2, highlightcolor=ACCENT,
                                        justify="center")
        self.recv_code_entry.pack(side="left")
        self.recv_code_entry.config(state="disabled")
        self.recv_code_btn = flat_btn(crow, "Onayla ✓", self._submit_code, bg=GOLD, fg="black",
                                      size=11, pad=(16, 8))
        self.recv_code_btn.pack(side="left", padx=(8, 0))
        self.recv_code_btn.config(state="disabled")
        self._label(crow, "  Kodu gönderen kişinin ekranından okuyup yazın.", size=9,
                    color=MUTED, bg=CARD).pack(side="left")
        self.recv_code_entry.bind("<Return>", lambda e: self._submit_code())

        # İlerleme
        pf = tk.Frame(f, bg=BG)
        pf.pack(fill="x", pady=(12, 0))
        self.recv_bar = ttk.Progressbar(pf, style="FB.Horizontal.TProgressbar", maximum=100, value=0)
        self.recv_bar.pack(fill="x")
        prow = tk.Frame(pf, bg=BG)
        prow.pack(fill="x", pady=(4, 0))
        self.recv_pct_lbl = self._label(prow, "%0", size=11, bold=True)
        self.recv_pct_lbl.pack(side="left")
        self.recv_speed_lbl = self._label(prow, "Hız: —", size=10, color=MUTED)
        self.recv_speed_lbl.pack(side="left", padx=(18, 0))
        self.recv_eta_lbl = self._label(prow, "Kalan: --:--", size=10, color=MUTED)
        self.recv_eta_lbl.pack(side="right")

        self.recv_status_lbl = self._label(f, "Hazır.", size=10, color=FG)
        self.recv_status_lbl.pack(anchor="w", pady=(6, 0))

        self.recv_log = tk.Text(f, bg=CARD, fg=FG, height=7, relief="flat",
                                font=("Consolas", 9), state="disabled", wrap="word",
                                highlightthickness=0)
        self.recv_log.pack(fill="both", expand=True, pady=(6, 0))
        return f

    def _reset_recv(self):
        self.recv_bar.config(value=0)
        self.recv_pct_lbl.config(text="%0")
        self.recv_speed_lbl.config(text="Hız: —")
        self.recv_eta_lbl.config(text="Kalan: --:--")
        self.recv_status_lbl.config(text="Hazır.", fg=FG)
        self.recv_btn.config(state="normal", text="📥  Bağlan ve Dosya Al")
        self.recv_stop_btn.config(state="disabled")
        self.recv_code_entry.config(state="normal")
        self.recv_code_entry.delete(0, "end")
        self.recv_code_entry.config(state="disabled")
        self.recv_code_btn.config(state="disabled")
        self._recv_log_clear()

    def _recv_log_clear(self):
        self.recv_log.config(state="normal")
        self.recv_log.delete("1.0", "end")
        self.recv_log.config(state="disabled")

    def _recv_log(self, text):
        self.recv_log.config(state="normal")
        self.recv_log.insert("end", text.rstrip("\n") + "\n")
        self.recv_log.see("end")
        self.recv_log.config(state="disabled")

    def _browse_dir(self):
        d = filedialog.askdirectory(title="Kayıt klasörünü seçin",
                                    initialdir=self.recv_dir_var.get() or os.path.expanduser("~"))
        if d:
            self.recv_dir_var.set(d)

    def _submit_code(self):
        if self.recv_code_entry.cget("state") != "normal":
            return
        code = self.recv_code_entry.get().strip()
        if not re.fullmatch(r"\d{6}", code.replace(" ", "")):
            messagebox.showwarning(APP_NAME, "6 haneli bir kod girin.")
            return
        self.recv_code_entry.config(state="disabled")
        self.recv_code_btn.config(state="disabled")
        self.gate.submit(code)

    def _start_recv(self):
        if self.worker and self.worker.is_alive():
            return
        host = self.recv_host.get().strip()
        port_s = self.recv_port.get().strip()
        pw = self.recv_pw.get().strip()
        save_dir = self.recv_dir_var.get().strip()
        if not host:
            messagebox.showwarning(APP_NAME, "Gönderenin IP adresini girin.")
            return
        try:
            port = int(port_s)
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showwarning(APP_NAME, "Geçerli bir port girin (1-65535).")
            return
        if len(normalize_password(pw)) < 6:
            messagebox.showwarning(APP_NAME, "Şifreyi doğru girin (en az 6 karakter).")
            return
        if not save_dir:
            save_dir = os.path.expanduser("~")
        try:
            os.makedirs(save_dir, exist_ok=True)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Klasör oluşturulamadı: {exc}")
            return
        self.save_dir = save_dir

        self.recv_bar.config(value=0)
        self.recv_pct_lbl.config(text="%0")
        self.recv_speed_lbl.config(text="Hız: —")
        self.recv_eta_lbl.config(text="Kalan: --:--")
        self._recv_log_clear()
        self.recv_btn.config(state="disabled")
        self.recv_stop_btn.config(state="normal")
        self.recv_code_entry.config(state="disabled")
        self.recv_code_btn.config(state="disabled")

        self.gate = CodeGate()
        self.sess = Session()
        self.worker = threading.Thread(
            target=run_receiver,
            args=(host, port, pw, save_dir, self.q, self.sess, self.gate.ask),
            daemon=True)
        self.worker.start()

    # ------------------------------------------------------------------ #
    # GENEL KONTROLLER
    # ------------------------------------------------------------------ #
    def _stop(self):
        if self.sess is not None:
            self.sess.kill()
        self.gate.cancel()
        if self.mode == "send":
            self.send_status_lbl.config(text="Durduruluyor…", fg=GOLD)
        elif self.mode == "recv":
            self.recv_status_lbl.config(text="Durduruluyor…", fg=GOLD)

    def _back(self):
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno(APP_NAME, "Aktarım sürüyor. Durdurup çıkmak istiyor musunuz?"):
                return
            self._stop()
            self.after(300, lambda: None)
            time.sleep(0.15)
        self._show("home")

    def _on_close(self):
        try:
            if self.sess is not None:
                self.sess.kill()
            self.gate.cancel()
        except Exception:
            pass
        self.root.destroy()

    # ------------------------------------------------------------------ #
    # İş parçacığı mesajlarını işle
    # ------------------------------------------------------------------ #
    def _poll(self):
        try:
            for _ in range(200):
                msg = self.q.get_nowait()
                self._handle(msg)
        except queue.Empty:
            pass
        except Exception:
            pass
        if not self._closing:
            self.root.after(60, self._poll)

    def _handle(self, msg):
        t = msg.get("type")
        if t == "status":
            if self.mode == "send":
                self.send_status_lbl.config(text=msg["text"], fg=FG)
            else:
                self.recv_status_lbl.config(text=msg["text"], fg=FG)

        elif t == "lan":
            self.send_addr_lbl.config(text="  " + msg["text"], fg=ACCENT)

        elif t == "public":
            self.send_net_lbl.config(
                text=self.send_net_lbl.cget("text") + f"İnternet adresi: {msg['text']}   ")

        elif t == "upnp":
            if msg.get("ok"):
                self.send_net_lbl.config(
                    text=self.send_net_lbl.cget("text") +
                         f"Router'da {msg.get('port')} TCP portu otomatik açıldı ✓")
            else:
                self.send_net_lbl.config(
                    text=self.send_net_lbl.cget("text") +
                         f"Router otomatik port açmayı desteklemedi. Farklı ağdaysanız modeminizde "
                         f"TCP {msg.get('port')} portunu yönlendirin.")

        elif t == "code":
            c = msg["code"]
            self.code_lbl.config(text=f"{c[:3]} {c[3:]}")
            self._send_log(f"Doğrulama kodu: {c}")

        elif t == "need_code":
            self.recv_code_entry.config(state="normal")
            self.recv_code_entry.focus_set()
            self.recv_code_btn.config(state="normal")

        elif t == "files":
            lines = [f"Alınacak dosyalar ({len(msg['files'])}):"]
            for f in msg["files"]:
                lines.append(f"  • {f['name']}   {human_bytes(f['size'])}")
            self._recv_log("\n".join(lines))

        elif t == "progress":
            total = max(msg.get("total", 0), 1)
            pct = min(100.0, msg.get("done", 0) * 100.0 / total)
            speed = msg.get("speed", 0)
            eta = msg.get("eta", 0)
            if self.mode == "send":
                self.send_bar.config(value=pct)
                self.send_pct_lbl.config(text=f"%{pct:.1f}")
                self.send_speed_lbl.config(text=f"Hız: {human_bytes(speed)}/sn")
                self.send_eta_lbl.config(text=f"Kalan: {fmt_time(eta)}")
            else:
                self.recv_bar.config(value=pct)
                self.recv_pct_lbl.config(text=f"%{pct:.1f}")
                self.recv_speed_lbl.config(text=f"Hız: {human_bytes(speed)}/sn")
                self.recv_eta_lbl.config(text=f"Kalan: {fmt_time(eta)}")

        elif t == "log":
            if self.mode == "send":
                self._send_log(msg["text"])
            else:
                self._recv_log(msg["text"])

        elif t == "saved":
            self._recv_log(f"\nKayıt klasörü: {msg['dir']}")

        elif t == "done":
            if self.mode == "send":
                self.send_bar.config(value=100)
                self.send_pct_lbl.config(text="%100")
                self.send_status_lbl.config(text=msg["text"], fg=GREEN)
                self._send_log("\n" + msg["text"])
                self.send_btn.config(state="normal")
                self.send_stop_btn.config(state="disabled")
                self.send_pw_entry.config(state="normal")
            else:
                self.recv_bar.config(value=100)
                self.recv_pct_lbl.config(text="%100")
                self.recv_status_lbl.config(text=msg["text"], fg=GREEN)
                self._recv_log("\n" + msg["text"])
                self.recv_btn.config(state="normal")
                self.recv_stop_btn.config(state="disabled")
            self._finish_ui()

        elif t == "error":
            if self.mode == "send":
                self.send_status_lbl.config(text="Hata: " + msg["text"], fg=RED)
                self._send_log("HATA: " + msg["text"])
                self.send_btn.config(state="normal")
                self.send_stop_btn.config(state="disabled")
                self.send_pw_entry.config(state="normal")
            else:
                self.recv_status_lbl.config(text="Hata: " + msg["text"], fg=RED)
                self._recv_log("HATA: " + msg["text"])
                self.recv_btn.config(state="normal")
                self.recv_stop_btn.config(state="disabled")
            self._finish_ui()

    def _finish_ui(self):
        try:
            if self.mode == "recv":
                self.recv_code_entry.config(state="disabled")
                self.recv_code_btn.config(state="disabled")
        except Exception:
            pass


def main():
    if AESGCM is None:
        try:
            r = tk.Tk()
            r.withdraw()
            messagebox.showerror(APP_NAME, "cryptography kütüphanesi bulunamadı.\n"
                                           "Kurulum: pip install cryptography")
        except Exception:
            print("cryptography kütüphanesi bulunamadı. Kurulum: pip install cryptography")
        return

    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
