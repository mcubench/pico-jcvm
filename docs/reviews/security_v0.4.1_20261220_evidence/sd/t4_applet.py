#!/usr/bin/env python3
"""T4: emulator ISD session across applet select (no SSD collision); applet-AID SSD shadowing."""
import sys
sys.path.insert(0, "/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/sd")
from sdlib import *  # noqa
app = bytes.fromhex("4A43416C675465737431")
with emulator("t4") as card:
    log("== T4.1 applet select before any SSD")
    select(card, app, "SELECT host applet (no SSD yet)")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    select(card, app, "SELECT applet")
    card.x("00A4040000", "SELECT ISD again")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS with pre-applet-select session")
    log("== T4.2 SSD with the host applet's AID shadows it")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(app, b"\x80"), "INSTALL SSD with host applet AID")
    select(card, app, "SELECT applet AID after SSD install")
    card.x("80CA00E000", "GET DATA key info -> SSD context?")
