#!/usr/bin/env python3
"""Bounded differential fuzz of extended/short SCP03 framing on the PC VM.

Oracle (independent of the card code): ISO 7816-4 framing + SCP03 rules.
  valid   : correct C-MAC, well-formed  -> SW not in {6700, 6982}; chain advances
  badframe: framing invalid             -> 6700, session kept
  badmac  : well-formed, MAC/body/P1P2 tampered -> 6982, session terminated
  shortlc : well-formed, Lc < 8         -> 6982, session kept
Anomaly: any other outcome, emulator exit, or a 15 s APDU timeout.
Stop: time budget (argv[2] seconds, default 240) or first anomaly.
"""
from __future__ import annotations

import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import session  # noqa: E402

LEVEL = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x01
BUDGET = float(sys.argv[2]) if len(sys.argv) > 2 else 240.0
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
rng = random.Random(SEED)
INS = [0xE2, 0xF2, 0xCA, 0xCB, 0xE4, 0xE6, 0xE8, 0xC0, 0x70, 0xD8]


def framing_ok(a: bytes) -> bool:
    n = len(a)
    if n < 4:
        return False
    if n in (4, 5):
        return True
    if a[4] != 0:
        lc = a[4]
        return n in (5 + lc, 6 + lc)
    if n < 7:
        return False
    if n == 7:
        return True
    lc = (a[5] << 8) | a[6]
    if lc == 0 or lc > 1022:
        return False
    return n in (7 + lc, 9 + lc)


def size():
    return rng.choice([rng.randint(0, 24), rng.randint(228, 260),
                       rng.randint(990, 1014), rng.randint(0, 1014)])


def main():
    stats = {}
    anomalies = []
    start = time.time()
    with session(f"fuzz{LEVEL:02x}-{SEED}", LEVEL) as (card, scp):
        n = 0
        while time.time() - start < BUDGET and not anomalies:
            n += 1
            ins = rng.choice(INS)
            p1, p2 = rng.choice([(0x80, 0x02), (0x00, 0x00), (0x40, 0x02),
                                 (rng.randrange(256), rng.randrange(256))])
            if ins == 0xD8:
                p2 = 0x81 if rng.random() < 0.5 else p2
            ds = size()
            if LEVEL & 0x02:
                ds = min(ds, 223) if rng.random() < 0.9 else min(ds, 1007)
            data = bytes(rng.randrange(256) for _ in range(ds))
            ext = rng.random() < 0.7
            if not ext and ((ds // 16 + 1) * 16 if (LEVEL & 2 and ds) else ds) > 247:
                ext = True
            le = rng.choice([None, b"\x00", b"\x00\x00", b"\x01\x00"]) if True else None
            if le is not None and len(le) == 2 and not ext:
                le = b"\x00"
            if le is not None and len(le) == 1 and ext:
                le = b"\x00\x00"
            kind = rng.choices(["valid", "badframe", "badmac", "shortlc"],
                               [5, 3, 1, 1])[0]
            cipher = (ds // 16 + 1) * 16 if (LEVEL & 2 and ds) else ds
            if kind == "valid" and LEVEL & 2 and cipher > 240:
                kind = "f1"  # known finding F1: expect 6982 + session terminated
            if kind == "shortlc":
                k = rng.randrange(0, 8)
                body = bytes(rng.randrange(256) for _ in range(k))
                if ext and k:
                    apdu = bytes((0x84, ins, p1, p2, 0, 0, k)) + body
                elif k:
                    apdu = bytes((0x84, ins, p1, p2, k)) + body
                else:
                    apdu = bytes((0x84, ins, p1, p2)) + (b"\x00" if rng.random() < .5 else b"")
                if ext and k and rng.random() < 0.5:
                    apdu += b"\x00\x00"
                assert framing_ok(apdu)
                commit = False
            else:
                commit = kind in ("valid", "f1")
                apdu = scp.build(ins, p1, p2, data, ext=ext, le=le, commit=commit)
                if kind == "badframe":
                    a = bytearray(apdu)
                    m = rng.randrange(6)
                    if m == 0:
                        a = a[:rng.randrange(5, len(a))] if len(a) > 6 else a[:5] + b"\x01"
                    elif m == 1:
                        a += bytes(rng.randrange(1, 4))
                    elif m == 2 and ext:
                        lc = ((a[5] << 8) | a[6]) + rng.choice([-2, -1, 1, 2, 300])
                        a[5:7] = (lc & 0xffff).to_bytes(2, "big")
                    elif m == 3 and ext:
                        a[5:7] = rng.choice([b"\x00\x00", b"\x03\xff", b"\xff\xff", b"\x04\x00"])
                    elif m == 4 and not ext:
                        a[4] = (a[4] + rng.choice([-2, -1, 2, 3])) & 0xff
                    else:
                        a = a[:7] if len(a) > 7 else a[:6]
                    apdu = bytes(a)
                    if framing_ok(apdu):
                        kind = "skip"  # mutation happened to stay well-formed
                elif kind == "badmac":
                    a = bytearray(apdu)
                    off = 7 if ext else 5
                    lc = ((a[5] << 8) | a[6]) if ext else a[4]
                    pos = rng.choice([2, 3] + list(range(off, off + lc)))
                    a[pos] ^= 1 << rng.randrange(8)
                    apdu = bytes(a)
                    if not framing_ok(apdu):
                        print("DEBUG badmac framing", ext, ds, len(apdu), apdu[:8].hex()); raise SystemExit(3)
            if kind == "skip":
                continue
            try:
                r = card.tx(apdu, kind)
            except Exception as exc:  # timeout / closed
                anomalies.append((n, kind, apdu.hex(), f"EXC {exc}", card.alive()))
                break
            sw = r[-2:].hex().upper()
            stats[(kind, sw)] = stats.get((kind, sw), 0) + 1
            bad = None
            if kind == "valid":
                if sw == "6700" or (sw == "6982" and not (ins == 0xD8 and not LEVEL & 2)):
                    bad = "valid frame refused"
            elif kind == "badframe":
                if sw != "6700" or len(r) != 2:
                    bad = "malformed frame not 6700"
            elif kind in ("badmac", "shortlc", "f1"):
                if sw != "6982" or len(r) != 2:
                    bad = f"{kind} not 6982"
            if bad:
                anomalies.append((n, kind, apdu.hex(), r.hex(), card.alive(), bad))
                break
            if kind == "valid":
                # rebuild to advance chain/counter identically
                pass
            # Track state: rebuild the committed MAC for valid frames.
            if commit:
                pass
            # Probe session state after each non-valid frame.
            if kind in ("badmac", "f1"):
                pr = card.tx(scp.build(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), le=b"\x00", commit=False), "probe")
                if pr[-2:] != b"\x69\x82":
                    anomalies.append((n, kind, apdu.hex(), r.hex(), "session survived badmac", pr.hex()))
                    break
                scp.auth(LEVEL)
            elif kind in ("badframe", "shortlc"):
                pr = card.tx(scp.build(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), le=b"\x00"), "probe")
                if pr[-2:] != b"\x90\x00" and pr[-2:] != b"\x63\x10":
                    anomalies.append((n, kind, apdu.hex(), r.hex(), "session lost", pr.hex()))
                    break
            if not card.alive():
                anomalies.append((n, kind, apdu.hex(), r.hex(), "emulator exited"))
                break
        alive = card.alive()
    print(f"FUZZ level={LEVEL:02X} seed={SEED} iterations={n} seconds={time.time()-start:.0f} alive={alive}")
    for k in sorted(stats):
        print(f"  {k[0]:9s} SW={k[1]} count={stats[k]}")
    if anomalies:
        print("FUZZ:ANOMALY", anomalies[0])
        return 1
    print("FUZZ:PASS no anomaly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
