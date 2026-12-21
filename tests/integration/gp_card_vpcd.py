"""Card-manager test harness for the PC emulator over VPCD.

SCP03 at every security level (C-MAC, C-DECRYPTION, R-MAC, R-ENC), short and
extended commands, Supplementary Security Domains and DAP-signed loads. The
emulator runs on an ephemeral port with a private copy of the ROM mask and a
fresh memory image in a temporary directory, so tests can run in parallel and
never write build/choupi-pc state.
"""
from __future__ import annotations

import hashlib
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
from cap_load_code import ensure_algtest_load_code  # noqa: E402
from fixture_paths import fixture_path  # noqa: E402

EMULATOR = ROOT / "build/choupi-pc/choupi"
ROM_MASK = ROOT / "build/choupi-pc/flash"
EMPTY_CARD_AID = bytes.fromhex("4A43416C675465737431")
ISD_AID = bytes.fromhex("A000000151000000")
DEFAULT_KEY = bytes.fromhex("404142434445464748494A4B4C4D4E4F")
SSD_PACKAGE = bytes.fromhex("A0000001515350")
SSD_MODULE = bytes.fromhex("A000000151535041")
PRIV_SD = b"\x80"
PRIV_DAP = b"\xC0"
PRIV_MANDATED_DAP = b"\xC1"


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def ecb(key: bytes, block: bytes, decrypt: bool = False) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(block) + o.finalize()


def cbc(key: bytes, iv: bytes, data: bytes, decrypt: bool = False) -> bytes:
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


def lv(b: bytes) -> bytes:
    return bytes((len(b),)) + b


def ber_length(n: int) -> bytes:
    if n < 0x80:
        return bytes((n,))
    if n < 0x100:
        return b"\x81" + bytes((n,))
    return b"\x82" + n.to_bytes(2, "big")


def tlv(tag: int, value: bytes) -> bytes:
    return bytes((tag,)) + ber_length(len(value)) + value


def sw(response: bytes) -> int:
    return int.from_bytes(response[-2:], "big")


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise RuntimeError("VPCD connection closed")
        out += chunk
    return out


def _send(conn: socket.socket, payload: bytes) -> None:
    conn.sendall(len(payload).to_bytes(2, "big") + payload)


def _recv(conn: socket.socket) -> bytes:
    return _recv_exact(conn, int.from_bytes(_recv_exact(conn, 2), "big"))


class Card:
    def __init__(self, conn: socket.socket, verbose: bool):
        self.conn = conn
        self.verbose = verbose

    def x(self, apdu: bytes | str, label: str = "") -> bytes:
        if isinstance(apdu, str):
            apdu = bytes.fromhex(apdu.replace(" ", ""))
        _send(self.conn, apdu)
        response = _recv(self.conn)
        if self.verbose:
            print(f"  >> {apdu.hex().upper()}  [{label}]\n  << {response.hex().upper()}",
                  flush=True)
        return response

    def select(self, aid: bytes, label: str = "SELECT") -> bytes:
        return self.x(bytes((0, 0xA4, 4, 0, len(aid))) + aid + b"\x00", label)

    def power_cycle(self) -> None:
        _send(self.conn, b"\x00")
        _send(self.conn, b"\x01")


class Scp:
    """Host side of one SCP03 session (S8 mode, one keyset)."""

    def __init__(self, card: Card, keys=(DEFAULT_KEY, DEFAULT_KEY, DEFAULT_KEY)):
        self.card = card
        self.enc, self.mac, self.dek = keys
        self.cv = bytes(16)
        self.counter = 0
        self.level = 0

    def open(self, level: int = 0x01, kvn: int = 0) -> bytes:
        host = bytes.fromhex("0123456789ABCDEF")
        r = self.card.x(bytes((0x80, 0x50, kvn, 0, 8)) + host + b"\x00", "INITIALIZE UPDATE")
        if sw(r) != 0x9000:
            return r
        ctx = host + r[13:21]
        self.s_enc = kdf(self.enc, 0x04, ctx, 128)
        self.s_mac = kdf(self.mac, 0x06, ctx, 128)
        self.s_rmac = kdf(self.mac, 0x07, ctx, 128)
        cryptogram = kdf(self.s_mac, 0x01, ctx, 64)[:8]
        header = bytes((0x84, 0x82, level, 0x00, 0x10))
        mac = aes_cmac(self.s_mac, bytes(16) + header + cryptogram)
        r = self.card.x(header + cryptogram + mac[:8] + b"\x00", "EXTERNAL AUTHENTICATE")
        if sw(r) == 0x9000:
            self.cv = mac
            self.level = level
            self.counter = 0
        return r

    def build(self, ins: int, p1: int, p2: int, data: bytes, *, extended: bool = False,
              le: bytes | None = b"\x00", cla: int = 0x84) -> bytes:
        body = data
        if self.level & 0x02:
            self.counter += 1
            if data:
                icv = ecb(self.s_enc, self.counter.to_bytes(16, "big"))
                padded = data + b"\x80"
                padded += bytes((-len(padded)) % 16)
                body = cbc(self.s_enc, icv, padded)
        lc = len(body) + 8
        if extended:
            header = bytes((cla, ins, p1, p2, 0)) + lc.to_bytes(2, "big")
        else:
            header = bytes((cla, ins, p1, p2, lc))
        self.cv = aes_cmac(self.s_mac, self.cv + header + body)
        return header + body + self.cv[:8] + (le or b"")

    def cmd(self, ins: int, p1: int, p2: int, data: bytes, label: str = "", **kw) -> bytes:
        return self.card.x(self.build(ins, p1, p2, data, **kw), label)

    def unwrap(self, response: bytes) -> bytes | None:
        """Check R-MAC (and undo R-ENC); None when the protection is wrong."""
        if not self.level & 0x10 or len(response) < 2:
            return response[:-2]
        status = response[-2:]
        if status[0] not in (0x90, 0x62, 0x63):
            return b"" if len(response) == 2 else None
        if len(response) < 10:
            return None
        data, mac = response[:-10], response[-10:-2]
        if aes_cmac(self.s_rmac, self.cv + data + status)[:8] != mac:
            return None
        if self.level & 0x20 and data:
            icv = ecb(self.s_enc, b"\x80" + self.counter.to_bytes(15, "big"))
            plain = cbc(self.s_enc, icv, data, decrypt=True).rstrip(b"\x00")
            if not plain.endswith(b"\x80"):
                return None
            data = plain[:-1]
        return data


def ssd_install_data(aid: bytes, privileges: bytes) -> bytes:
    return (lv(SSD_PACKAGE) + lv(SSD_MODULE) + lv(aid) + lv(privileges) +
            lv(b"\xC9\x00") + b"\x00")


def dap_public_key_data(private_key, kvn: int = 0x73) -> bytes:
    n = private_key.public_key().public_numbers().n.to_bytes(128, "big")
    return bytes((kvn,)) + b"\xA1\x81\x80" + n + b"\xA0\x03\x01\x00\x01" + b"\x00"


def dap_private_key():
    pem = Path(fixture_path("gp-dap.key.priv")).read_bytes()
    return serialization.load_pem_private_key(pem, None)


def dap_sign(private_key, load_file_hash: bytes) -> bytes:
    return private_key.sign(load_file_hash, padding.PKCS1v15(), hashes.SHA1())


def unsigned_cap_code() -> bytes:
    order = ["Header", "Directory", "Import", "Applet", "Class", "Method",
             "StaticField", "Export", "ConstantPool", "RefLocation"]
    cap = zipfile.ZipFile(fixture_path("gp-dap.cap.unsigned"))
    names = {n.rsplit("/", 1)[-1][:-4]: n for n in cap.namelist() if n.endswith(".cap")}
    return b"".join(cap.read(names[c]) for c in order if c in names)


CAP_PACKAGE = bytes.fromhex("0102030405")


def install_for_load(scp: Scp, load_hash: bytes = b"", sd: bytes = ISD_AID) -> bytes:
    return scp.cmd(0xE6, 0x02, 0x00, lv(CAP_PACKAGE) + lv(sd) + lv(load_hash) + b"\x00\x00",
                   "INSTALL [for load]")


def load_blocks(scp: Scp, body: bytes, chunk: int = 200, first: int = 0,
                count: int | None = None) -> bytes:
    """Send LOAD blocks [first, first+count); returns the last response."""
    blocks = [body[i:i + chunk] for i in range(0, len(body), chunk)]
    last = len(blocks) if count is None else min(len(blocks), first + count)
    response = b""
    for index in range(first, last):
        p1 = 0x80 if index == len(blocks) - 1 else 0x00
        response = scp.cmd(0xE8, p1, index, blocks[index], f"LOAD #{index}")
        if sw(response) != 0x9000:
            return response
    return response


def load_file_body(prefix: bytes = b"") -> bytes:
    return prefix + tlv(0xC4, unsigned_cap_code())


def sha256_of_code() -> bytes:
    return hashlib.sha256(unsigned_cap_code()).digest()


@contextmanager
def emulator(verbose: bool = False):
    """A fresh empty card on its own port and memory image."""
    with tempfile.TemporaryDirectory(prefix="gp-card-vpcd-") as tmp:
        work = Path(tmp)
        rom = work / "rom-mask.bin"
        shutil.copyfile(ROM_MASK, rom)
        load_code = ensure_algtest_load_code(ROOT)
        memory = work / "card.bin"
        memory.write_bytes(b"")
        log = work / "emulator.log"
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            host, port = listener.getsockname()
            command = [str(ROOT / "tools/env"), str(EMULATOR), "-m", str(memory), "-s",
                       "--vpcd", f"{host}:{port}", "--applet-aid", EMPTY_CARD_AID.hex(),
                       "--package-id", "63", "--cap-code", str(load_code),
                       "--rom-mask", str(rom)]
            with log.open("wb") as log_file:
                process = subprocess.Popen(command, cwd=work, stdout=log_file,
                                           stderr=subprocess.STDOUT, start_new_session=True)
            conn = None
            try:
                listener.settimeout(60)
                conn, _ = listener.accept()
                conn.settimeout(60)
                _send(conn, b"\x01")
                _send(conn, b"\x04")
                _recv(conn)  # ATR
                yield Card(conn, verbose)
            except Exception:
                sys.stderr.write(log.read_text(errors="replace")[-4000:])
                raise
            finally:
                if conn is not None:
                    conn.close()
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
