#!/usr/bin/env python3
"""Physical run of tests/integration/scp03_rate_limit_vpcd_test.py over PC/SC.

Reuses the libpcsclite wrapper of scp03_failure_physical.py; the card reset is
SCardReconnect with SCARD_RESET_CARD.
WARNING: the scenario locks card management on the token for good (GP-03,
user decision 2026-11-30). Only an empty-card reflash recovers it, which erases
all applets. It refuses to run unless PICO_JCVM_ALLOW_GP_LOCK=1.
Usage: PICO_JCVM_ALLOW_GP_LOCK=1 scp03_rate_limit_physical.py '<exact reader name>'
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
sys.path.insert(0, str(ROOT / "tests/hardware"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
import scp03_failure_physical as pcsc  # noqa: E402

SCARD_RESET_CARD = 1


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    if os.environ.get("PICO_JCVM_ALLOW_GP_LOCK") != "1":
        raise SystemExit("refusing: this test permanently locks card management; "
                         "set PICO_JCVM_ALLOW_GP_LOCK=1 on a token you will wipe afterwards")
    card = pcsc.Card(sys.argv[1])
    vpcd.exchange = lambda connection, command, label: connection.transmit(command)
    import scp03_rate_limit_vpcd_test as scenario  # noqa: E402

    def reset(connection) -> None:
        protocol = ctypes.c_ulong()
        pcsc.check(pcsc.LIB.SCardReconnect(connection.handle, pcsc.SCARD_SHARE_SHARED,
                                           pcsc.SCARD_PROTOCOL_T1, SCARD_RESET_CARD,
                                           ctypes.byref(protocol)), "reconnect")
        connection.transmit(bytes.fromhex("00A4040000"))

    try:
        connection_reset = reset
        card.transmit(bytes.fromhex("00A4040000"))
        return scenario.run(card, connection_reset)
    finally:
        card.close()


if __name__ == "__main__":
    raise SystemExit(main())
