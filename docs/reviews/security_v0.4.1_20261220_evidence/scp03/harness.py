"""Attack harness: PC VM emulator over VPCD with scratch storage, and an SCP03
host supporting levels 01/03/13/33 and short/extended framing."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path("/home/agentdev/projects/pico2-jcvm")
SCRATCH = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

aes_cmac = vpcd.aes_cmac
kdf = vpcd.scp03_kdf
KEY = vpcd.STATIC_KEY


def aes_ecb(key, block):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def cbc(key, iv, data, enc=True):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    x = c.encryptor() if enc else c.decryptor()
    return x.update(data) + x.finalize()


def pad80(data):
    data = data + b"\x80"
    return data + bytes((-len(data)) % 16)


class Card:
    """Emulator process + raw VPCD connection."""

    def __init__(self, name):
        self.name = name
        self.dummy = SCRATCH / "algtest-v184-load-code.bin"
        if not self.dummy.exists():
            shutil.copy(ROOT / "build/tests/jcalgtest/algtest-v184-load-code.bin", self.dummy)
        self.memory = SCRATCH / f"mem-{name}.bin"
        self.memory.write_bytes(b"")
        Path(f"{self.memory}.cap-registry").unlink(missing_ok=True)
        self.log_path = SCRATCH / f"log-{name}.log"
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        host, port = self.listener.getsockname()
        cmd = [str(ROOT / "tools/env"), str(ROOT / "build/choupi-pc/choupi"),
               "-m", str(self.memory), "-s", "--vpcd", f"{host}:{port}",
               "--applet-aid", vpcd.EMPTY_CARD_AID.hex(), "--package-id", "63",
               "--cap-code", str(self.dummy), "--rom-mask",
               str(ROOT / "build/choupi-pc/flash")]
        self.log = self.log_path.open("wb")
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdout=self.log, stderr=self.log,
                                     start_new_session=True)
        self.listener.settimeout(60)
        self.conn, _ = self.listener.accept()
        self.conn.settimeout(15)
        vpcd.send_message(self.conn, b"\x01")
        vpcd.send_message(self.conn, b"\x04")
        atr = vpcd.receive_message(self.conn)
        assert atr == bytes.fromhex("3B800181"), atr

    def tx(self, apdu: bytes, label="") -> bytes:
        return vpcd.exchange(self.conn, apdu, label)

    def alive(self):
        return self.proc.poll() is None

    def close(self):
        try:
            self.conn.close()
        except OSError:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


class Scp:
    def __init__(self, card: Card):
        self.card = card

    def auth(self, level=0x01, host_challenge=bytes.fromhex("0123456789ABCDEF")):
        c = self.card
        r = c.tx(bytes.fromhex("8050000008") + host_challenge + b"\x00", "IU")
        assert r[-2:] == b"\x90\x00", r.hex()
        cc = r[13:21]
        ctx = host_challenge + cc
        self.s_enc = kdf(KEY, 0x04, ctx, 128)
        self.s_mac = kdf(KEY, 0x06, ctx, 128)
        self.s_rmac = kdf(KEY, 0x07, ctx, 128)
        card_crypt = kdf(self.s_mac, 0x00, ctx, 64)[:8]
        assert card_crypt == r[21:29]
        hc = kdf(self.s_mac, 0x01, ctx, 64)[:8]
        self.cv = bytes(16)
        hdr = bytes((0x84, 0x82, level, 0x00, 0x10))
        mac = aes_cmac(self.s_mac, self.cv + hdr + hc)
        self.cv = mac
        r = c.tx(hdr + hc + mac[:8] + b"\x00", "EA")
        assert r[-2:] == b"\x90\x00", r.hex()
        self.level = level
        self.counter = 0
        return r

    def build(self, ins, p1, p2, data, ext=False, le=None, commit=True,
              cla=0x84, lc_delta=0, mac_ext=None, encrypt=True):
        """Return wire APDU. le: None, int (bytes) appended raw."""
        counter = self.counter
        if self.level & 0x02:
            counter += 1
            if data and encrypt:
                icv = aes_ecb(self.s_enc, counter.to_bytes(16, "big"))
                data = cbc(self.s_enc, icv, pad80(data))
        lc = len(data) + 8
        if mac_ext is None:
            mac_ext = ext
        mac_hdr = (bytes((cla, ins, p1, p2, 0)) + lc.to_bytes(2, "big")) if mac_ext \
            else bytes((cla, ins, p1, p2, lc & 0xff))
        mac = aes_cmac(self.s_mac, self.cv + mac_hdr + data)
        wl = lc + lc_delta
        hdr = (bytes((cla, ins, p1, p2, 0)) + wl.to_bytes(2, "big")) if ext \
            else bytes((cla, ins, p1, p2, wl & 0xff))
        apdu = hdr + data + mac[:8]
        if le is not None:
            apdu += le
        if commit:
            self.cv = mac
            self.counter = counter
        return apdu

    def unwrap(self, r):
        """Verify R-MAC and decrypt R-ENC on 9000/62/63 responses."""
        sw = r[-2:]
        if not (self.level & 0x10) or not (sw == b"\x90\x00" or sw[0] in (0x62, 0x63)):
            return r, None
        body, rmac = r[:-10], r[-10:-2]
        exp = aes_cmac(self.s_rmac, self.cv + body + sw)[:8]
        ok = exp == rmac
        if self.level & 0x20 and body:
            icv_in = bytearray(self.counter.to_bytes(16, "big"))
            icv_in[0] = 0x80
            icv = aes_ecb(self.s_enc, bytes(icv_in))
            plain = cbc(self.s_enc, icv, body, enc=False)
            plain = plain.rstrip(b"\x00")
            assert plain[-1] == 0x80
            body = plain[:-1]
        return body + sw, ok

    def cmd(self, ins, p1, p2, data, label="", **kw):
        return self.card.tx(self.build(ins, p1, p2, data, **kw), label)


@contextmanager
def session(name, level=0x01):
    card = Card(name)
    try:
        r = card.tx(bytes.fromhex("00A4040000"), "SELECT ISD")
        assert r[-2:] == b"\x90\x00", r.hex()
        scp = Scp(card)
        scp.auth(level)
        yield card, scp
    finally:
        card.close()
