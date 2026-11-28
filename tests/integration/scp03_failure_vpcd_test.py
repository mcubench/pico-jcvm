#!/usr/bin/env python3
"""Step 4 candidate C3 (GP-03, GP-08): SCP03 failures must end the session.

A: a protected command with a wrong C-MAC returns 6982, and the session is
   closed, so a correctly MACed follow-up (chained as if the bad command never
   happened) is also refused.
B: a failed EXTERNAL AUTHENTICATE discards the challenge, so the correct
   cryptogram for the same INITIALIZE UPDATE is refused.
A fresh INITIALIZE UPDATE + EXTERNAL AUTHENTICATE must still succeed.
Build the max_crypto PC VM first.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402

GET_STATUS = (0xF2, 0x80, 0x02, bytes.fromhex("4F00"))


def protected(scp: vpcd.Scp03, corrupt: bool) -> bytes:
    """Send GET STATUS; with corrupt=True the MAC is wrong and the host
    chaining value is not advanced (the card must not advance it either)."""
    ins, p1, p2, data = GET_STATUS
    lc = len(data) + 8
    header = bytes((0x84, ins, p1, p2, lc))
    full_mac = vpcd.aes_cmac(scp.session_mac,
                             scp.chaining_value + header[:4] + bytes((lc,)) + data)
    mac = bytes(b ^ 0xFF for b in full_mac[:8]) if corrupt else full_mac[:8]
    if not corrupt:
        scp.chaining_value = full_mac
    return vpcd.exchange(scp.connection, header + data + mac + b"\x00",
                         "GET STATUS (bad MAC)" if corrupt else "GET STATUS")


def main() -> int:
    results = []
    with empty_card_session("scp03-failure-vpcd") as (connection, scp):
        bad = protected(scp, corrupt=True)
        results.append(("A bad C-MAC refused", bad[-2:] == b"\x69\x82", bad))
        follow = protected(scp, corrupt=False)
        results.append(("A session closed after bad C-MAC",
                        follow[-2:] != b"\x90\x00", follow))

        host_challenge = bytes.fromhex("0011223344556677")
        init = vpcd.exchange(connection, bytes.fromhex("8050000008")
                             + host_challenge + b"\x00", "INITIALIZE UPDATE")
        if init[-2:] != b"\x90\x00":
            raise RuntimeError(f"INITIALIZE UPDATE failed: {init.hex().upper()}")
        context = host_challenge + init[13:21]
        session_mac = vpcd.scp03_kdf(vpcd.STATIC_KEY, 0x06, context, 128)
        cryptogram = vpcd.scp03_kdf(session_mac, 0x01, context, 64)[:8]
        header = bytes.fromhex("8482010010")

        def auth(data: bytes) -> bytes:
            mac = vpcd.aes_cmac(session_mac, bytes(16) + header[:4]
                                + bytes((len(data) + 8,)) + data)[:8]
            return vpcd.exchange(connection, header + data + mac + b"\x00",
                                 "EXTERNAL AUTHENTICATE")

        wrong = auth(bytes(b ^ 0x01 for b in cryptogram))
        results.append(("B wrong cryptogram refused", wrong[-2:] == b"\x69\x82", wrong))
        retry = auth(cryptogram)
        results.append(("B challenge discarded after failure",
                        retry[-2:] != b"\x90\x00", retry))

        fresh = vpcd.Scp03(connection)
        fresh.authenticate()
        ok = fresh.command(*GET_STATUS, "GET STATUS after fresh session")
        results.append(("fresh session works", ok[-2:] in (b"\x90\x00", b"\x63\x10"), ok))
    failures = 0
    for name, passed, response in results:
        print(f"TEST:{'PASS' if passed else 'FAIL'} {name} sw={response[-2:].hex().upper()}")
        failures += not passed
    print(f"TEST:SUMMARY pass={len(results) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
