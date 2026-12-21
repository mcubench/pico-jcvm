#!/usr/bin/env python3
"""T5: real applet instance. ISD session across applet select in the emulator,
and SSD/instance AID collision both ways."""
import sys
sys.path.insert(0, "/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/sd")
sys.path.insert(0, "/home/agentdev/projects/pico2-jcvm/tests/integration")
from pathlib import Path
from sdlib import *  # noqa
import pc_vpcd_multipackage_test as vp

class Adapter:
    def __init__(self, s): self.s = s
    def command(self, ins, p1, p2, data, label, expected=(0x9000, 0x6310)):
        r = self.s.cmd(ins, p1, p2, data, label)
        if sw(r) not in expected and sw(r) >> 8 != 0x61:
            raise RuntimeError(f"{label}: {r.hex()}")
        return r

cap = Path(__file__).parent / "cap/AlgTest_v1.8.5_jc305.cap"
code, pkg, applets = vp.load_code(cap)
log(f"pkg={pkg.hex()} applets={[a.hex() for a in applets]}")
with emulator("t5") as card:
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    import sdlib
    vp.load_package(Adapter(isd), code, pkg)
    inst = applets[0]
    vp.install_applet(Adapter(isd), pkg, inst, inst)
    log("== T5.1 SSD with instance AID / package AID / applet-class AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(inst, b"\x80"), "INSTALL SSD = instance AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(pkg, b"\x80"), "INSTALL SSD = package AID")
    other = bytes.fromhex("0A0B0C0D0E0F")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(other, b"\x80"), "INSTALL SSD 0A0B0C0D0E0F")
    vp.install_applet(Adapter(isd), pkg, inst, other, expected_statuses=(0x9000, 0x6A80, 0x6985, 0x6A89, 0x6A84, 0x6F00, 0x6A88, 0x6A82))
    log("== T5.2 ISD session across applet select (firmware resets)")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    select(card, inst, "SELECT applet instance")
    card.x("00A4040000", "SELECT ISD again")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS with session opened before applet select")
