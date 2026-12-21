#!/usr/bin/env python3
"""Targeted extended-APDU SCP03 attacks against the PC VM (VPCD)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import session  # noqa: E402

GS = bytes.fromhex("4F00")


def h(b, n=40):
    s = b.hex().upper()
    return s if len(s) <= 2 * n else f"{s[:2*n]}...({len(b)}B){s[-20:]}"


def log(label, apdu, r):
    print(f"{label}\n   C: {h(apdu)}\n   R: {h(r)}  SW={r[-2:].hex().upper()}", flush=True)


def run(card, scp, label, apdu):
    r = card.tx(apdu, label)
    log(label, apdu, r)
    return r


def probe(card, scp, label="  probe: short GET STATUS on chain"):
    apdu = scp.build(0xF2, 0x80, 0x02, GS, le=b"\x00")
    r = card.tx(apdu, label)
    r2, ok = scp.unwrap(r)
    print(f"{label} -> SW={r[-2:].hex().upper()} rmac_ok={ok}", flush=True)
    return r[-2:]


def part_a():
    print("=== A: C-DECRYPTION (level 03) extended commands ===")
    for size in (16, 239, 240, 300, 1000):
        with session(f"a{size}", 0x03) as (card, scp):
            apdu = scp.build(0xE2, 0x00, 0x00, (bytes(range(256)) * 4)[:size], ext=True)
            run(card, scp, f"A ext STORE DATA plaintext={size} cipher={((size//16)+1)*16}", apdu)
            probe(card, scp)
    # Realistic consumer: LOAD of a 400-byte block under C-DECRYPTION.
    with session("aload", 0x03) as (card, scp):
        pkg = bytes.fromhex("A00000006203010C01")
        ifl = bytes((len(pkg),)) + pkg + bytes.fromhex("08A000000151000000") + b"\x00\x00\x00"
        run(card, scp, "A INSTALL [for load] (short, C-DEC)", scp.build(0xE6, 0x02, 0x00, ifl, le=b"\x00"))
        block = bytes.fromhex("C482018C") + bytes(396)
        run(card, scp, "A LOAD last block 400 bytes ext (C-DEC)", scp.build(0xE8, 0x80, 0x00, block, ext=True, le=b"\x00\x00"))
        probe(card, scp)
    with session("aload1", 0x01) as (card, scp):
        run(card, scp, "A' INSTALL [for load] (C-MAC only)", scp.build(0xE6, 0x02, 0x00, ifl, le=b"\x00"))
        run(card, scp, "A' LOAD last block 400 bytes ext (C-MAC only)", scp.build(0xE8, 0x80, 0x00, block, ext=True, le=b"\x00\x00"))
        probe(card, scp)


def part_b():
    print("=== B: framing boundaries at level 01 ===")
    with session("b", 0x01) as (card, scp):
        run(card, scp, "B1 ext Lc=1022 (body 1014) INS E2", scp.build(0xE2, 0, 0, bytes(1014), ext=True))
        probe(card, scp)
        run(card, scp, "B2 ext Lc=1023 (body 1015) INS E2", scp.build(0xE2, 0, 0, bytes(1015), ext=True, commit=False))
        probe(card, scp)
        run(card, scp, "B3 ext Lc=8 (body 0) INS E2", scp.build(0xE2, 0, 0, b"", ext=True))
        probe(card, scp)
        run(card, scp, "B4 ext Lc=0007 (7 bytes)", bytes.fromhex("84E2000000000711223344556677"))
        probe(card, scp)
        run(card, scp, "B5a case 4E Le=0000 GET STATUS", scp.build(0xF2, 0x80, 0x02, GS, ext=True, le=b"\x00\x00"))
        probe(card, scp)
        run(card, scp, "B5b case 4E Le=0001 GET STATUS", scp.build(0xF2, 0x80, 0x02, GS, ext=True, le=b"\x00\x01"))
        probe(card, scp)
        run(card, scp, "B6 ext Lc + 1-byte Le", scp.build(0xF2, 0x80, 0x02, GS, ext=True, le=b"\x00", commit=False))
        probe(card, scp)
        run(card, scp, "B7a 84E2000000 (case 2S Le=00)", bytes.fromhex("84E2000000"))
        probe(card, scp)
        run(card, scp, "B7b 84E200000001 (truncated ext header)", bytes.fromhex("84E200000001"))
        probe(card, scp)
        run(card, scp, "B8 case 2E 84F28002000000", bytes.fromhex("84F28002000000"))
        probe(card, scp)
        run(card, scp, "B8b case 2E Le=FFFF", bytes.fromhex("84F2800200FFFF"))
        probe(card, scp)
        run(card, scp, "B11 ext Lc=0000 with body", bytes.fromhex("84E2000000000011223344556677889900"))
        probe(card, scp)
        run(card, scp, "B12 ext Lc=1022 + Le + 1 trailing byte", scp.build(0xE2, 0, 0, bytes(1014), ext=True, le=b"\x00\x00\x00", commit=False))
        probe(card, scp)
        run(card, scp, "B12b ext Lc declares 300, frame carries 299", scp.build(0xE2, 0, 0, bytes(292), ext=True, lc_delta=1, commit=False))
        probe(card, scp)
        run(card, scp, "B14 CLA 80 ext E2 (no MAC) on active channel", bytes.fromhex("80E20000000004DEADBEEF"))
        probe(card, scp)
        run(card, scp, "B15 CLA 80 ext GET DATA 9F7F on active", bytes.fromhex("80CA9F7F000000"))
        probe(card, scp)
        run(card, scp, "B16 ext SELECT ISD on active", bytes.fromhex("00A404000000 08A000000151000000".replace(" ", "")))
        probe(card, scp)
    with session("b9", 0x01) as (card, scp):
        run(card, scp, "B9 ext frame, MAC over short header (format swap)", scp.build(0xE2, 0, 0, bytes(32), ext=True, mac_ext=False))
        probe(card, scp)
    with session("b9b", 0x01) as (card, scp):
        run(card, scp, "B9b short frame, MAC over ext header", scp.build(0xE2, 0, 0, bytes(32), ext=False, mac_ext=True))
        probe(card, scp)
    with session("b10", 0x01) as (card, scp):
        apdu = scp.build(0xF2, 0x80, 0x02, GS, ext=True, le=b"\x00\x00")
        run(card, scp, "B10 ext GET STATUS", apdu)
        run(card, scp, "B10 replay same ext GET STATUS", apdu)
        probe(card, scp)


def part_c():
    print("=== C: R-MAC / R-ENC on extended commands (level 33 / 13) ===")
    for level in (0x13, 0x33):
        with session(f"c{level:02x}", level) as (card, scp):
            for p1 in (0x80, 0x40, 0x20, 0x10):
                apdu = scp.build(0xF2, p1, 0x02, GS, ext=True, le=b"\x00\x00")
                r = card.tx(apdu, "GS")
                plain, ok = scp.unwrap(r)
                print(f"C level={level:02X} ext GET STATUS P1={p1:02X} SW={r[-2:].hex().upper()} wire_len={len(r)} plain={h(plain)} rmac_ok={ok}")
            apdu = scp.build(0xCA, 0x00, 0x66, b"", ext=True, le=b"\x00\x00", cla=0x84)
            r = card.tx(apdu, "GD")
            plain, ok = scp.unwrap(r)
            print(f"C level={level:02X} ext GET DATA 0066 SW={r[-2:].hex().upper()} wire_len={len(r)} plain={h(plain)} rmac_ok={ok}")
            probe(card, scp)


def part_d():
    print("=== D: INITIALIZE UPDATE / state leakage ===")
    with session("d1", 0x01) as (card, scp):
        run(card, scp, "D1 ext-framed INIT UPDATE on active channel", bytes.fromhex("80500000000008") + bytes(8) + b"\x00\x00")
        probe(card, scp, "  probe: old chain after malformed IU")
    with session("d2", 0x01) as (card, scp):
        run(card, scp, "D2 fresh INIT UPDATE (valid) on active channel", bytes.fromhex("8050000008") + bytes(8) + b"\x00")
        probe(card, scp, "  probe: old chain before EXT AUTH")
        run(card, scp, "D2 bogus EXT AUTH", bytes.fromhex("8482010010") + bytes(16) + b"\x00")
        probe(card, scp, "  probe: old chain after failed EXT AUTH")
    with session("d3", 0x01) as (card, scp):
        run(card, scp, "D3 EXT AUTH again on active channel", bytes.fromhex("8482010010") + bytes(16) + b"\x00")
        probe(card, scp, "  probe: chain after EA-on-active")
        run(card, scp, "D3b ext-framed EXT AUTH on active channel", bytes.fromhex("848201000010") + bytes(16) + b"\x00\x00")
        probe(card, scp, "  probe: chain after ext EA")


def part_e():
    print("=== E: unauthenticated extended forms ===")
    from harness import Card
    card = Card("e")
    try:
        run(card, None, "E0 short SELECT ISD", bytes.fromhex("00A4040000"))
        for label, a in (
            ("E3 ext GET DATA 2E 80CA0066", "80CA0066000000"),
            ("E4 ext ISO GET DATA 00CB", "00CB3FFF000005 5C035F7F00 0000"),
            ("E5 ext GET DATA app list", "80CA2F00000002 5C00 0000"),
            ("E6 malformed ext GET DATA", "80CA0066000005 112233"),
            ("E7 ext GET RESPONSE 00C0", "00C00000000100"),
            ("E8 ext INIT UPDATE", "80500000000008 0123456789ABCDEF 0000"),
            ("E9 ext GET STATUS no session", "80F28002000002 4F00 0000"),
            ("E10 ext SELECT by unknown AID", "00A404000000 05A000000999"),
            ("E10b ext GET DATA 2E after ext SELECTs", "80CA0066000000"),
            ("E1 ext SELECT ISD", "00A404000000 08A000000151000000"),
            ("E2 ext SELECT case 4E", "00A404000000 08A000000151000000 0000"),
            ("E11 short GET DATA 0066 after ext SELECT", "80CA006600"),
        ):
            run(card, None, label, bytes.fromhex(a.replace(" ", "")))
        print("alive:", card.alive())
    finally:
        card.close()


if __name__ == "__main__":
    parts = sys.argv[1:] or ["a", "b", "c", "d", "e"]
    for p in parts:
        globals()[f"part_{p}"]()
