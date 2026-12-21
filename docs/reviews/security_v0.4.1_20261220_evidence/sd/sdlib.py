"""Scratch attack harness for SSD / per-domain SCP03 on the PC VPCD emulator.

Private copies of the ROM mask and load code; memory image in this dir.
Never touches build/ state other than reading the emulator binary.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path("/home/agentdev/projects/pico2-jcvm")
HERE = Path(__file__).resolve().parent
EMU = ROOT / "build/choupi-pc/choupi"
ROM = HERE / "rom-flash.bin"
LOADCODE = HERE / "algtest-load-code.bin"
EMPTY_CARD_AID = bytes.fromhex("4A43416C675465737431")
DEFAULT_KEY = bytes.fromhex("404142434445464748494A4B4C4D4E4F")
LOG = []


def log(line: str) -> None:
    print(line, flush=True)
    LOG.append(line)


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def ecb(key: bytes, block: bytes, decrypt=False) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(block) + o.finalize()


def cbc(key: bytes, iv: bytes, data: bytes, decrypt=False) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def kdf(key: bytes, const: int, ctx: bytes, bits: int) -> bytes:
    d = bytearray(32)
    d[11] = const
    d[13:15] = bits.to_bytes(2, "big")
    d[15] = 1
    d[16:] = ctx
    return aes_cmac(key, bytes(d))


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise RuntimeError("vpcd closed")
        b += c
    return b


def send_msg(s, payload: bytes):
    s.sendall(len(payload).to_bytes(2, "big") + payload)


def recv_msg(s) -> bytes:
    n = int.from_bytes(recv_exact(s, 2), "big")
    return recv_exact(s, n)


class Card:
    def __init__(self, conn):
        self.conn = conn

    def x(self, apdu: bytes | str, label: str = "") -> bytes:
        if isinstance(apdu, str):
            apdu = bytes.fromhex(apdu.replace(" ", ""))
        send_msg(self.conn, apdu)
        r = recv_msg(self.conn)
        log(f"  >> {apdu.hex().upper()}  [{label}]")
        log(f"  << {r.hex().upper()}")
        return r

    def power_cycle(self):
        send_msg(self.conn, b"\x00")
        send_msg(self.conn, b"\x01")
        log("  -- VPCD power off/on")

    def reset(self):
        send_msg(self.conn, b"\x02")
        log("  -- VPCD reset")


def sw(r: bytes) -> int:
    return int.from_bytes(r[-2:], "big")


class Scp:
    def __init__(self, card: Card, keys=(DEFAULT_KEY, DEFAULT_KEY, DEFAULT_KEY)):
        self.card = card
        self.enc, self.mac, self.dek = keys
        self.cv = bytes(16)
        self.counter = 0
        self.level = 0

    def init_update(self, kvn=0, host=bytes.fromhex("0123456789ABCDEF")):
        self.host = host
        r = self.card.x(bytes((0x80, 0x50, kvn, 0, 8)) + host + b"\x00",
                        f"INITIALIZE UPDATE kvn={kvn:02X}")
        if sw(r) != 0x9000:
            return r
        self.card_ch = r[13:21]
        ctx = host + self.card_ch
        self.s_enc = kdf(self.enc, 0x04, ctx, 128)
        self.s_mac = kdf(self.mac, 0x06, ctx, 128)
        self.s_rmac = kdf(self.mac, 0x07, ctx, 128)
        exp_card = kdf(self.s_mac, 0x00, ctx, 64)[:8]
        self.card_cryptogram_ok = exp_card == r[21:29]
        log(f"  .. card cryptogram {'OK' if self.card_cryptogram_ok else 'MISMATCH'} kvn={r[10]:02X}")
        return r

    def ext_auth(self, level=0x01, corrupt=False):
        ctx = self.host + self.card_ch
        hc = bytearray(kdf(self.s_mac, 0x01, ctx, 64)[:8])
        if corrupt:
            hc[0] ^= 1
        hdr = bytes((0x84, 0x82, level, 0x00, 0x10))
        self.cv = bytes(16)
        m = aes_cmac(self.s_mac, self.cv + hdr + bytes(hc))
        r = self.card.x(hdr + bytes(hc) + m[:8] + b"\x00",
                        f"EXTERNAL AUTHENTICATE level={level:02X}{' corrupt' if corrupt else ''}")
        if sw(r) == 0x9000:
            self.cv = m
            self.level = level
            self.counter = 0
        return r

    def open(self, level=0x01, kvn=0):
        r = self.init_update(kvn)
        if sw(r) != 0x9000:
            return r
        return self.ext_auth(level)

    def cmd(self, ins, p1, p2, data: bytes, label="", cla=0x84, le=True):
        body = data
        if self.level & 0x02:
            self.counter += 1
            if data:
                icv = ecb(self.s_enc, self.counter.to_bytes(16, "big"))
                padded = data + b"\x80"
                padded += bytes((-len(padded)) % 16)
                body = cbc(self.s_enc, icv, padded)
        lc = len(body) + 8
        hdr = bytes((cla, ins, p1, p2, lc))
        m = aes_cmac(self.s_mac, self.cv + hdr + body)
        self.cv = m
        return self.card.x(hdr + body + m[:8] + (b"\x00" if le else b""), label)


def put_key_data(kvn: int, dek: bytes, keys) -> bytes:
    out = bytes((kvn,))
    for k in keys:
        kcv = ecb(k, bytes([1] * 16))[:3]
        out += bytes((0x88, 0x11, 0x10)) + ecb(dek, k) + b"\x03" + kcv
    return out


def lv(b: bytes) -> bytes:
    return bytes((len(b),)) + b


def ssd_install_data(aid: bytes, privs: bytes = b"\x80", params=b"\xC9\x00") -> bytes:
    return (lv(bytes.fromhex("A0000001515350")) + lv(bytes.fromhex("A000000151535041")) +
            lv(aid) + lv(privs) + lv(params) + b"\x00")


def select(card: Card, aid: bytes, label="SELECT") -> bytes:
    return card.x(bytes((0, 0xA4, 4, 0, len(aid))) + aid + b"\x00", label)


@contextmanager
def emulator(name: str, fresh=True):
    if not ROM.exists():
        shutil.copyfile(ROOT / "build/choupi-pc/flash", ROM)
    if not LOADCODE.exists():
        shutil.copyfile(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin", LOADCODE)
    mem = HERE / f"mem-{name}.bin"
    if fresh:
        mem.write_bytes(b"")
        Path(f"{mem}.cap-registry").unlink(missing_ok=True)
    logp = HERE / f"emu-{name}.log"
    with socket.socket() as lst:
        lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        host, port = lst.getsockname()
        cmd = [str(ROOT / "tools/env"), str(EMU), "-m", str(mem), "-s", "--vpcd",
               f"{host}:{port}", "--applet-aid", EMPTY_CARD_AID.hex(), "--package-id",
               "63", "--cap-code", str(LOADCODE), "--rom-mask", str(ROM)]
        with logp.open("wb") as lf:
            p = subprocess.Popen(cmd, cwd=HERE, stdout=lf, stderr=lf, start_new_session=True)
        try:
            lst.settimeout(60)
            conn, _ = lst.accept()
            conn.settimeout(60)
            send_msg(conn, b"\x01")
            send_msg(conn, b"\x04")
            atr = recv_msg(conn)
            assert atr == bytes.fromhex("3B800181"), atr
            yield Card(conn)
        finally:
            try:
                conn.close()
            except Exception:
                pass
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
