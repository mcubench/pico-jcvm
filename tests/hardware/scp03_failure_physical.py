#!/usr/bin/env python3
"""Physical run of tests/integration/scp03_failure_vpcd_test.py over PC/SC.

Uses libpcsclite through ctypes (pyscard is not installed) and replaces the
harness exchange() so the same SCP03 helper drives the real CCID path, where
the card-manager routing differs from the PC dispatcher.
Usage: scp03_failure_physical.py '<exact reader name>'
"""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402

LIB = ctypes.CDLL("libpcsclite.so.1")
SCARD_SCOPE_SYSTEM, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T1 = 2, 2, 2
SCARD_LEAVE_CARD = 0


class IoRequest(ctypes.Structure):
    _fields_ = [("protocol", ctypes.c_ulong), ("length", ctypes.c_ulong)]


def check(rc: int, what: str) -> None:
    if rc != 0:
        raise RuntimeError(f"{what} failed rc=0x{rc & 0xffffffff:08X}")


class Card:
    def __init__(self, reader: str):
        self.context = ctypes.c_long()
        check(LIB.SCardEstablishContext(SCARD_SCOPE_SYSTEM, None, None,
                                        ctypes.byref(self.context)), "establish")
        self.handle = ctypes.c_long()
        protocol = ctypes.c_ulong()
        check(LIB.SCardConnect(self.context, reader.encode(), SCARD_SHARE_SHARED,
                               SCARD_PROTOCOL_T1, ctypes.byref(self.handle),
                               ctypes.byref(protocol)), "connect")

    def transmit(self, apdu: bytes) -> bytes:
        receive = (ctypes.c_ubyte * 1024)()
        length = ctypes.c_ulong(len(receive))
        send = (ctypes.c_ubyte * len(apdu)).from_buffer_copy(apdu)
        check(LIB.SCardTransmit(self.handle, ctypes.byref(IoRequest(SCARD_PROTOCOL_T1, 8)),
                                send, len(apdu), None, receive, ctypes.byref(length)),
              "transmit")
        response = bytes(receive[:length.value])
        if response[-2:-1] == b"\x61":  # fetch chained response data
            response = response[:-2] + self.transmit(bytes((0, 0xC0, 0, 0, response[-1])))
        return response

    def close(self) -> None:
        LIB.SCardDisconnect(self.handle, SCARD_LEAVE_CARD)
        LIB.SCardReleaseContext(self.context)


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    card = Card(sys.argv[1])
    vpcd.exchange = lambda connection, command, label: connection.transmit(command)
    import scp03_failure_vpcd_test as scenario  # noqa: E402
    try:
        isd = vpcd.exchange(card, bytes.fromhex("00A4040000"), "SELECT ISD")
        if isd[-2:] != b"\x90\x00":
            raise RuntimeError(f"SELECT ISD failed: {isd.hex().upper()}")
        scp = vpcd.Scp03(card)
        scp.authenticate()
        return scenario.run(card, scp)
    finally:
        card.close()


if __name__ == "__main__":
    raise SystemExit(main())
