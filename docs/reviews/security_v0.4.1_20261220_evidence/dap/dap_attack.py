#!/usr/bin/env python3
"""DAP bypass attempts against a private VPCD emulator instance (ephemeral port, scratch flash)."""
import hashlib, os, socket, subprocess, sys, time, zipfile
from pathlib import Path
ROOT = Path('/home/agentdev/projects/pico2-jcvm')
sys.path.insert(0, str(ROOT / 'tests/integration'))
import pc_vpcd_multipackage_test as H
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

SCR = Path(__file__).resolve().parent / 'run'
CAP = Path(subprocess.check_output([str(ROOT / 'tools/fixture-path'), 'gp-dap.cap.unsigned'], text=True).strip())
VA_PRIV = serialization.load_pem_private_key((ROOT / 'tests/fixtures/local/gp-dap/test-dap-rsa-1k-priv.pem').read_bytes(), None)
ATTACKER = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ISD = H.ISD_AID
SD_A = bytes.fromhex('050505050505')  # mandated DAP
SD_B = bytes.fromhex('060606060606')  # attacker-created DAP SD
PKG = bytes.fromhex('0102030405')
results = []

def rec(name, got, want):
    ok = (got == want) if not callable(want) else want(got)
    results.append((name, got, want, ok))
    print(f"{'OK  ' if ok else 'FAIL'} {name}: got={got} want={want if not callable(want) else 'pred'}", flush=True)

def cap_code():
    order = ["Header", "Directory", "Import", "Applet", "Class", "Method", "StaticField", "Export", "ConstantPool", "RefLocation"]
    z = zipfile.ZipFile(CAP)
    names = {n.rsplit('/', 1)[-1][:-4]: n for n in z.namelist() if n.endswith('.cap')}
    return b''.join(z.read(names[c]) for c in order if c in names)
CODE = cap_code()

def tlv(t, v): return bytes([t]) + H.ber_length(len(v)) + v
def sign(priv, lfdbh): return priv.sign(lfdbh, padding.PKCS1v15(), hashes.SHA1())
def e2(aid, sig): return tlv(0xE2, tlv(0x4F, aid) + tlv(0xC3, sig))
def pubkey_data(priv, kvn=0x73):
    n = priv.public_key().public_numbers().n.to_bytes(128, 'big')
    return bytes([kvn]) + b'\xA1\x81\x80' + n + b'\xA0\x03\x01\x00\x01' + b'\x00'

class Card:
    def __init__(self, flash, tag):
        self.listener = socket.socket(); self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', 0)); self.listener.listen(1)
        host, port = self.listener.getsockname()
        self.log = SCR / f'emulator-{tag}.log'
        cmd = [str(ROOT / 'tools/env'), str(ROOT / 'build/choupi-pc/choupi'), '-m', str(flash), '-s',
               '--vpcd', f'{host}:{port}', '--vpcd-idle-timeout', '5', '--applet-aid', H.EMPTY_CARD_AID.hex(),
               '--package-id', '63', '--cap-code', str(ROOT / 'build/tests/jcalgtest/algtest-v184-load-code.bin'),
               '--rom-mask', str(SCR / 'rom-mask.bin')]
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdout=self.log.open('wb'), stderr=subprocess.STDOUT, start_new_session=True)
        self.conn, _ = H.accept_vpcd(self.listener, self.proc, 30, self.log, tag)
        self.conn.settimeout(60)
        H.send_message(self.conn, b'\x01'); H.send_message(self.conn, b'\x04')
        self.atr = H.receive_message(self.conn)
    def raw(self, apdu, label='raw'):
        return H.exchange(self.conn, apdu, label)
    def select(self, aid):
        return self.raw(bytes([0, 0xA4, 4, 0, len(aid)]) + aid + b'\x00', 'SELECT')
    def auth(self):
        self.scp = H.Scp03(self.conn); self.scp.authenticate(); return self.scp
    def cmd(self, ins, p1, p2, data, label='cmd'):
        r = self.scp.command(ins, p1, p2, data, label, expected_statuses=tuple(range(0x10000)))
        return r[-2:].hex().upper()
    def close(self):
        try:
            self.conn.close()
        except Exception: pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.terminate(); self.proc.wait(timeout=5)
        self.listener.close()

def isd_session(c):
    sw = c.select(ISD)[-2:].hex().upper(); assert sw == '9000', sw
    return c.auth()

def install_for_load(c, h, pkg=PKG, sd=ISD):
    return c.cmd(0xE6, 0x02, 0x00, H.lv(pkg) + H.lv(sd) + H.lv(h) + b'\x00\x00', 'INSTALL for load')

def load_blocks(c, body, chunk=200, label='LOAD'):
    blocks = [body[i:i + chunk] for i in range(0, len(body), chunk)] or [b'']
    sw = None
    for i, b in enumerate(blocks):
        sw = c.cmd(0xE8, 0x80 if i == len(blocks) - 1 else 0x00, i, b, f'{label}#{i}')
        if sw != '9000' and i != len(blocks) - 1:
            return f'{sw}@block{i}'
    return sw

def do_load(c, prefix=b'', h=None, code=CODE, chunk=200):
    if h is None: h = hashlib.sha256(code).digest()
    sw = install_for_load(c, h)
    if sw != '9000': return f'INSTALL:{sw}'
    return load_blocks(c, prefix + tlv(0xC4, code), chunk)

def pkg_listed(c):
    r = c.scp.command(0xF2, 0x20, 0x02, b'\x4F\x00', 'GET STATUS', expected_statuses=tuple(range(0x10000)))
    return PKG.hex().upper() in r.hex().upper()

def delete_pkg(c):
    return c.cmd(0xE4, 0x00, 0x00, b'\x4F' + bytes([len(PKG)]) + PKG, 'DELETE pkg')

def create_sd(c, aid, privs):
    data = H.lv(bytes.fromhex('A0000001515350')) + H.lv(bytes.fromhex('A000000151535041')) + H.lv(aid) + H.lv(privs) + b'\x00' + b'\x00'
    return c.cmd(0xE6, 0x0C, 0x00, data, 'INSTALL SSD')

def sd_put_dap(c, aid, priv, p1=0x00, kvn=0x73):
    sw = c.select(aid)[-2:].hex().upper()
    if sw != '9000': return f'SELECT:{sw}'
    c.auth()
    return c.cmd(0xD8, p1, 0x01, pubkey_data(priv, kvn), 'PUT KEY DAP')

def main():
    flash = SCR / 'card.bin'; flash.write_bytes(b'')
    for p in SCR.glob('card.bin.*'): p.unlink()
    c = Card(flash, 'a')
    try:
        h256 = hashlib.sha256(CODE).digest(); h1 = hashlib.sha1(CODE).digest()
        isd_session(c)
        rec('baseline unsigned load (no SSD)', do_load(c, h=b''), '9000')
        rec('baseline delete', delete_pkg(c), '9000')
        # --- SSD creation rules
        rec('SSD AID == ISD', create_sd(c, ISD, b'\xC1'), '6A80')
        rec('SSD A mandated (C1)', create_sd(c, SD_A, b'\xC1'), '9000')
        rec('SSD duplicate of A', create_sd(c, SD_A, b'\xC0'), '6A80')
        rec('SSD privilege without SD bit', create_sd(c, bytes.fromhex('070707070707'), b'\x41'), '6A80')
        rec('SSD AID len 4', create_sd(c, bytes.fromhex('07070707'), b'\xC0'), '6A80')
        rec('SSD AID len 17', create_sd(c, bytes(range(1, 18)), b'\xC0'), '6A80')
        # --- Mandated SD without DAP key
        rec('mandated SD no key: unsigned load', do_load(c, h=b''), '6982')
        rec('mandated SD no key: hash only', do_load(c), '6982')
        rec('mandated SD no key: E2 with VA sig', do_load(c, e2(SD_A, sign(VA_PRIV, h256))), '6982')
        rec('pkg not stored after refusals', pkg_listed(c), False)
        # --- INSTALL after refused load
        inst = H.lv(PKG) + H.lv(bytes.fromhex('0102030405060708')) + H.lv(bytes.fromhex('0102030405060708')) + b'\x03\x00\x00\x00\x00\x00'
        rec('INSTALL [for install] after refused load', c.cmd(0xE6, 0x0C, 0x00, inst, 'INSTALL'), lambda s: s != '9000')
        # --- attacker SD B (DAP, non mandated) with attacker key
        isd_session(c)
        rec('SSD B DAP (C0)', create_sd(c, SD_B, b'\xC0'), '9000')
        rec('PUT DAP key into B with default SD keys', sd_put_dap(c, SD_B, ATTACKER), '9000')
        isd_session(c)
        rec('load signed only for B (attacker) w/ mandated A present', do_load(c, e2(SD_B, sign(ATTACKER, h256))), '6982')
        # --- anyone with default SSD keys can install the mandated SD's DAP key (A never personalised)
        rec('PUT DAP key into mandated A using default SD keys (no ISD auth)', sd_put_dap(c, SD_A, VA_PRIV), '9000')
        isd_session(c)
        # --- parser / encoding attacks with A keyed
        sA = sign(VA_PRIV, h256)
        rec('E2 A sig truncated 127', do_load(c, e2(SD_A, sA[:127])), '6982')
        rec('E2 A sig 129 (00 prefix)', do_load(c, e2(SD_A, b'\x00' + sA)), '6982')
        rec('E2 A zero-length sig', do_load(c, e2(SD_A, b'')), '6982')
        rec('E2 A sig ok but no LFDBH in INSTALL', do_load(c, e2(SD_A, sA), h=b''), '6982')
        rec('E2 A valid sig, wrong code (hash mismatch)', do_load(c, e2(SD_A, sA), h=h256, code=CODE[:-1] + bytes([CODE[-1] ^ 1])), '6A80')
        rec('E2 A sig over SHA-256 LFDBH but LFDBH given as SHA-1', do_load(c, e2(SD_A, sA), h=h1), '6982')
        rec('E2 duplicated for A', do_load(c, e2(SD_A, sA) + e2(SD_A, sA)), '6A80')
        rec('E2 after C4', (lambda: (install_for_load(c, h256), load_blocks(c, tlv(0xC4, CODE) + e2(SD_A, sA)))[1])(), '6A80')
        rec('E2 A + E2 for ISD AID', do_load(c, e2(SD_A, sA) + e2(ISD, sA)), '6982')
        rec('E2 A + E2 unknown SD', do_load(c, e2(SD_A, sA) + e2(bytes.fromhex('0909090909'), sA)), '6982')
        rec('E2 A with trailing junk inside E2', do_load(c, tlv(0xE2, tlv(0x4F, SD_A) + tlv(0xC3, sA) + b'\x00')), '6A80')
        rec('E2 A with prefix AID (05x5)', do_load(c, e2(SD_A[:5], sA)), '6982')
        rec('E2 A non-minimal BER 82 00 xx (accepted leniency)', do_load(c, b'\xE2\x82\x00' + bytes([len(tlv(0x4F, SD_A) + tlv(0xC3, sA))]) + tlv(0x4F, SD_A) + tlv(0xC3, sA)), '9000')
        rec('cleanup', delete_pkg(c), '9000')
        rec('E2 A split across LOAD blocks (chunk 7)', do_load(c, e2(SD_A, sA), chunk=7), '9000')
        rec('cleanup2', delete_pkg(c), '9000')
        rec('E2 A + E2 B (both valid)', do_load(c, e2(SD_A, sA) + e2(SD_B, sign(ATTACKER, h256))), '9000')
        rec('cleanup3', delete_pkg(c), '9000')
        rec('E2 A + E2 B (B invalid sig) -> refuse', do_load(c, e2(SD_A, sA) + e2(SD_B, sA)), '6982')
        # SHA-1 LFDBH accepted under mandated DAP
        rec('SHA-1 LFDBH signed by VA accepted', do_load(c, e2(SD_A, sign(VA_PRIV, h1)), h=h1), '9000')
        rec('cleanup4', delete_pkg(c), '9000')
        # LOAD resumed in a later ISD session, block numbering continues
        install_for_load(c, h256)
        body = e2(SD_A, sA) + tlv(0xC4, CODE)
        c.cmd(0xE8, 0x00, 0x00, body[:100], 'LOAD#0')
        isd_session(c)
        rec('LOAD continued after re-auth (same session object)', c.cmd(0xE8, 0x80, 0x01, body[100:300], 'LOAD#1'), lambda s: s != '9000')
        # Replace DAP key of A from the SSD (default keys) with attacker key -> attacker can sign
        rec('replace A DAP key with attacker key (P1=KVN)', sd_put_dap(c, SD_A, ATTACKER, p1=0x73, kvn=0x74), '9000')
        isd_session(c)
        rec('load signed by attacker key for A now accepted', do_load(c, e2(SD_A, sign(ATTACKER, h256))), '9000')
        rec('cleanup5', delete_pkg(c), '9000')
        # SD context restrictions
        c.select(SD_A); c.auth()
        rec('SSD context LOAD', c.cmd(0xE8, 0x80, 0x00, tlv(0xC4, CODE[:50]), 'LOAD in SD'), '6985')
        rec('SSD context DELETE itself', c.cmd(0xE4, 0x00, 0x00, b'\x4F\x06' + SD_A, 'DELETE in SD'), '6985')
        rec('SSD context create SSD', c.cmd(0xE6, 0x0C, 0x00, b'', 'INSTALL in SD'), '6985')
        # Mandated A deleted by ISD -> unsigned load works
        isd_session(c)
        rec('ISD deletes mandated-DAP SSD', c.cmd(0xE4, 0x00, 0x00, b'\x4F\x06' + SD_A, 'DELETE A'), '9000')
        rec('unsigned load after mandated SSD deleted', do_load(c, h=b''), '9000')
        rec('cleanup6', delete_pkg(c), '9000')
        # Recreate A with C1 afterwards: no key -> refuses again
        rec('re-create A mandated', create_sd(c, SD_A, b'\xC1'), '9000')
        rec('unsigned load after re-create', do_load(c, h=b''), '6982')
        # privilege 0x81 (Mandated bit but not DAP bit): treated as not mandated
        rec('SSD 0x81 created', create_sd(c, bytes.fromhex('080808080808'), b'\x81'), '9000')
    finally:
        c.close()
    bad = [r for r in results if not r[3]]
    print(f'SUMMARY total={len(results)} unexpected={len(bad)}')
    for r in bad: print('UNEXPECTED', r[0], r[1])

main()
