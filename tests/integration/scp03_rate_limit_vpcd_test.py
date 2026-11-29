#!/usr/bin/env python3
"""GP-03 (user decision 2026-11-29): persistent SCP03 failure counter.

After 10 consecutive failed EXTERNAL AUTHENTICATE attempts, the card accepts
only one attempt per card reset (others answer 6983) until one succeeds. The
limit is never permanent (SRX-03). Build the max_crypto PC VM first.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402

LIMIT = 10


def attempt(connection, correct: bool) -> bytes:
    host_challenge = bytes.fromhex("0011223344556677")
    init = vpcd.exchange(connection, bytes.fromhex("8050000008") + host_challenge
                         + b"\x00", "INITIALIZE UPDATE")
    if init[-2:] != b"\x90\x00":
        return init
    context = host_challenge + init[13:21]
    session_mac = vpcd.scp03_kdf(vpcd.STATIC_KEY, 0x06, context, 128)
    cryptogram = vpcd.scp03_kdf(session_mac, 0x01, context, 64)[:8]
    if not correct:
        cryptogram = bytes(b ^ 0x01 for b in cryptogram)
    header = bytes.fromhex("8482010010")
    mac = vpcd.aes_cmac(session_mac, bytes(16) + header[:4]
                        + bytes((len(cryptogram) + 8,)) + cryptogram)[:8]
    return vpcd.exchange(connection, header + cryptogram + mac + b"\x00",
                         "EXTERNAL AUTHENTICATE")


def card_reset(connection) -> None:
    vpcd.send_message(connection, b"\x02")  # reader reset
    vpcd.send_message(connection, b"\x04")  # ATR request
    vpcd.receive_message(connection)
    vpcd.exchange(connection, bytes.fromhex("00A4040000"), "SELECT ISD")


def run(connection, reset) -> int:
    """Shared by the VPCD test and tests/hardware/scp03_rate_limit_physical.py."""
    results = []
    if True:
        statuses = [attempt(connection, False)[-2:].hex().upper()
                    for _ in range(LIMIT)]
        results.append((f"{LIMIT} wrong cryptograms refused",
                        all(s == "6982" for s in statuses), ",".join(statuses)))
        blocked = attempt(connection, True)[-2:].hex().upper()
        results.append(("further attempt in the same session blocked",
                        blocked == "6983", blocked))
        reset(connection)
        allowed = attempt(connection, True)[-2:].hex().upper()
        results.append(("one attempt after reset; correct key succeeds",
                        allowed == "9000", allowed))
        again = [attempt(connection, True)[-2:].hex().upper() for _ in range(2)]
        results.append(("counter cleared by success",
                        again == ["9000", "9000"], ",".join(again)))
    failures = 0
    for name, passed, detail in results:
        print(f"TEST:{'PASS' if passed else 'FAIL'} {name} sw={detail}")
        failures += not passed
    print(f"TEST:SUMMARY pass={len(results) - failures} fail={failures}")
    return 1 if failures else 0


def main() -> int:
    with empty_card_session("scp03-rate-limit-vpcd") as (connection, _scp):
        return run(connection, card_reset)


if __name__ == "__main__":
    raise SystemExit(main())
