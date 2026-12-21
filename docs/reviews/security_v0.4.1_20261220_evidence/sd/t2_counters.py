#!/usr/bin/env python3
"""T2: per-domain failure counters, lockout isolation, reset on success,
delete/re-create inheritance, select resets secure channel."""
import sys
sys.path.insert(0, "/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/sd")
from sdlib import *  # noqa

SD = bytes.fromhex("050505050505")
SD2 = bytes.fromhex("060606060606")
K1 = (bytes.fromhex("11" * 16), bytes.fromhex("22" * 16), bytes.fromhex("33" * 16))


def fail_once(card, aid, label):
    select(card, aid, f"SELECT {label}")
    s = Scp(card)
    r = s.init_update()
    if sw(r) != 0x9000:
        return sw(r)
    return sw(s.ext_auth(0x01, corrupt=True))


with emulator("t2") as card:
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card)
    isd.open(0x03)
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(SD, b"\x80"), "INSTALL SSD")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(SD2, b"\xC0"), "INSTALL SSD2 DAP")

    log("== T2.1 9 SSD failures, success resets?")
    for i in range(9):
        log(f"-- fail {i+1}: sw={fail_once(card, SD, 'SSD'):04X}")
    select(card, SD, "SELECT SSD")
    log(f"-- success after 9: {sw(Scp(card).open(0x01)):04X}")
    for i in range(9):
        log(f"-- fail again {i+1}: sw={fail_once(card, SD, 'SSD'):04X}")
    select(card, SD, "SELECT SSD")
    log(f"-- success after 9 more (proves reset on success): {sw(Scp(card).open(0x01)):04X}")

    log("== T2.2 lock SSD (10 failures), power-cycle in between")
    for i in range(10):
        if i == 5:
            card.power_cycle()
        log(f"-- fail {i+1}: sw={fail_once(card, SD, 'SSD'):04X}")
    select(card, SD, "SELECT SSD")
    s = Scp(card)
    s.init_update()
    card.power_cycle()
    select(card, SD, "SELECT SSD after power cycle")
    Scp(card).init_update()
    log("== T2.3 ISD and SSD2 unaffected by SSD lock")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card)
    isd.open(0x03)
    select(card, SD2, "SELECT SSD2")
    Scp(card).open(0x01)

    log("== T2.4 SSD2 failures don't touch ISD counter: 9 SSD2 fails then 9 ISD fails then ISD success")
    for i in range(9):
        fail_once(card, SD2, "SSD2")
    for i in range(9):
        card.x("00A4040000", "SELECT ISD")
        s = Scp(card); s.init_update(); s.ext_auth(0x01, corrupt=True)
    card.x("00A4040000", "SELECT ISD")
    log(f"-- ISD success: {sw(Scp(card).open(0x01)):04X}")
    select(card, SD2, "SELECT SSD2")
    log(f"-- SSD2 success: {sw(Scp(card).open(0x01)):04X}")

    log("== T2.5 SSD2: add DAP key, rotate keys; then ISD deletes SSD2 and re-creates same AID")
    select(card, SD2, "SELECT SSD2")
    s2 = Scp(card)
    s2.open(0x03)
    n = bytes([0xC0] + [0x55] * 126 + [0x01])
    dapkey = bytes((0x01,)) + b"\xA1\x81\x80" + n + b"\xA0\x03\x01\x00\x01" + b"\x00"
    s2.cmd(0xD8, 0x00, 0x01, dapkey, "SSD2 PUT KEY DAP")
    s2.cmd(0xD8, 0x00, 0x81, put_key_data(0x30, DEFAULT_KEY, K1), "SSD2 PUT KEY keyset KVN30")
    for i in range(4):
        fail_once(card, SD2, "SSD2 (charge 4)")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x03)
    isd.cmd(0xE4, 0x00, 0x00, bytes.fromhex("4F06") + SD2, "ISD DELETE SSD2")
    isd.cmd(0xE4, 0x00, 0x00, bytes.fromhex("4F06") + SD, "ISD DELETE locked SSD")
    isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(SD2, b"\xC1"), "re-INSTALL SSD2 with Mandated DAP")
    isd.cmd(0xF2, 0x40, 0x02, bytes.fromhex("4F00"), "GET STATUS 40")
    select(card, SD2, "SELECT new SSD2")
    card.x("80CA00E000", "new SSD2 key info")
    s = Scp(card)
    log(f"-- new SSD2 default-key auth: {sw(s.open(0x03)):04X}")
    s.cmd(0xD8, 0x01, 0x01, dapkey, "new SSD2 PUT KEY DAP replace KVN01 (inherit?)")
    s.cmd(0xD8, 0x00, 0x01, dapkey, "new SSD2 PUT KEY DAP add")
    select(card, SD, "SELECT deleted SSD")
    Scp(card).init_update()

    log("== T2.6 SELECT semantics: ISD session survives reselect / applet select?")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    card.x("00A4040000", "re-SELECT ISD (default)")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS after reselect ISD (expect 6982 if channel closed)")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    card.x("00A4040008A000000151000000", "re-SELECT ISD (explicit)")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS after explicit reselect")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    select(card, EMPTY_CARD_AID, "SELECT applet")
    card.x("00A4040000", "SELECT ISD again")
    isd.cmd(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ISD GET STATUS after applet select + ISD select")
    log("-- SSD session then reselect same SSD")
    select(card, SD2, "SELECT SSD2")
    s = Scp(card); s.open(0x01)
    select(card, SD2, "re-SELECT SSD2")
    s.cmd(0xF2, 0x40, 0x02, bytes.fromhex("4F00"), "SSD2 GET STATUS after reselect")
    log("-- SSD session then SELECT ISD: must not keep SSD session")
    select(card, SD2, "SELECT SSD2")
    s = Scp(card); s.open(0x01)
    card.x("00A4040000", "SELECT ISD")
    s.cmd(0xF2, 0x40, 0x02, bytes.fromhex("4F00"), "SSD2-MAC GET STATUS in ISD context")
    log("-- ISD session then SELECT SSD: ISD session must close")
    card.x("00A4040000", "SELECT ISD")
    isd = Scp(card); isd.open(0x01)
    select(card, SD2, "SELECT SSD2")
    isd.cmd(0xE4, 0x00, 0x00, bytes.fromhex("4F06") + SD2, "ISD-MAC DELETE SSD2 while SSD2 selected")
    log("-- SSD session then SELECT unknown AID (6A82): session kept?")
    select(card, SD2, "SELECT SSD2")
    s = Scp(card); s.open(0x01)
    select(card, bytes.fromhex("0909090909"), "SELECT unknown")
    s.cmd(0xF2, 0x40, 0x02, bytes.fromhex("4F00"), "SSD2 GET STATUS after failed select")
