#!/usr/bin/env python3
"""T3: AID namespace collisions, SD slot limit, ISD session vs applet select."""
import sys
sys.path.insert(0, "/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/sd")
from sdlib import *  # noqa

with emulator("t3") as card:
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card)
    isd.open(0x01)
    r = isd.cmd(0xF2, 0x20, 0x02, bytes.fromhex("4F00"), "GET STATUS 20 (packages)")
    r = isd.cmd(0xF2, 0x10, 0x02, bytes.fromhex("4F00"), "GET STATUS 10 (modules)")
    r = isd.cmd(0xF2, 0x40, 0x02, bytes.fromhex("4F00"), "GET STATUS 40 (apps)")
    pkg = bytes.fromhex("4A43416C6754657374")
    app = bytes.fromhex("4A43416C675465737431")
    # Install an instance of the preloaded package so an applet is selectable.
    data = lv(pkg) + lv(app) + lv(app) + bytes.fromhex("0100") + bytes.fromhex("02C900") + b"\x00"
    isd.cmd(0xE6, 0x0C, 0x00, data, "INSTALL applet instance")
    log("== T3.1 SSD AID collisions")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(app, b"\x80"), "INSTALL SSD with applet instance AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(pkg, b"\x80"), "INSTALL SSD with package AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(bytes.fromhex("A000000151000000"), b"\x80"), "INSTALL SSD with ISD AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(bytes.fromhex("A0000000620001"), b"\x80"), "INSTALL SSD with java.lang AID")
    sds = [bytes([0x11 * (i + 1)] * 6) for i in range(5)]
    for s in sds:
        isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(s, b"\x80"), f"INSTALL SSD {s.hex()}")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(sds[0], b"\x80"), "INSTALL duplicate SSD")
    data = lv(pkg) + lv(app) + lv(sds[0]) + bytes.fromhex("0100") + bytes.fromhex("02C900") + b"\x00"
    isd.cmd(0xE6, 0x0C, 0x00, data, "INSTALL applet instance with SSD AID")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(bytes.fromhex("0102030405"), b"\x80\x00"), "INSTALL SSD privs len 2")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(bytes.fromhex("0102030405"), b"\x40"), "INSTALL SSD privs without SD bit")

    log("== T3.2 ISD session survives applet select + ISD reselect? (firmware resets)")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card)
    isd.open(0x01)
    select(card, app, "SELECT applet")
    card.x("00A4040000", "SELECT ISD again")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS with pre-applet-select session")
    isd.cmd(0xE4, 0x00, 0x00, bytes.fromhex("4F06") + sds[1], "ISD DELETE SSD with stale session")
    log("== T3.3 ISD session; card reset; command")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card)
    isd.open(0x01)
    card.reset()
    card.x("00A4040000", "SELECT ISD")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "after reset")
