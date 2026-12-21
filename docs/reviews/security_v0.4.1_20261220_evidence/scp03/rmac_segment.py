#!/usr/bin/env python3
"""Pre-existing: segmented (61xx) card-manager responses under R-MAC."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import session
from attacks import h
for level in (0x01, 0x13):
    with session(f"seg{level:02x}", level) as (card, scp):
        for le in (0x00, 0x10):
            apdu = scp.build(0xCA, 0x2F, 0x00, bytes.fromhex("5C00"), le=bytes((le,)))
            r = card.tx(apdu, "GD")
            print(f"level={level:02X} short GET DATA 2F00 Le={le:02X} C={h(apdu)} R={h(r)} unwrap={scp.unwrap(r)}")
            if r[-2] == 0x61:
                gr = scp.build(0xC0, 0, 0, b"", le=bytes((r[-1],)))
                r2 = card.tx(gr, "GR")
                print(f"   GET RESPONSE C={h(gr)} R={h(r2)} unwrap={scp.unwrap(r2)}")
