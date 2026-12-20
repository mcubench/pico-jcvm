#!/usr/bin/env python3
"""Extended APDUs in the GP card manager (plan_gp_extapdu_20261220).

A: an extended-form GET STATUS passes the extended C-MAC (MAC over 00 Lc1 Lc2).
B: a 300-byte extended STORE DATA passes C-MAC (any status but 6982/6700).
C: an extended command with inconsistent length answers 6700 and keeps the
   session, so the next correctly chained short command still works.
Build the max_crypto PC VM first (tools/build-pc --profile max_crypto).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402


def extended(scp: vpcd.Scp03, ins: int, p1: int, p2: int, data: bytes,
             name: str, declared_extra: int = 0) -> bytes:
    """C-MAC only (level 01). declared_extra corrupts Lc without the MAC."""
    lc = len(data) + 8
    header = bytes((0x84, ins, p1, p2, 0x00)) + lc.to_bytes(2, "big")
    full_mac = vpcd.aes_cmac(scp.session_mac, scp.chaining_value + header + data)
    if declared_extra:
        header = header[:5] + (lc + declared_extra).to_bytes(2, "big")
    else:
        scp.chaining_value = full_mac
    return vpcd.exchange(scp.connection, header + data + full_mac[:8], name)


class Pcsc:
    """Minimal libpcsclite client (pyscard is not installed). Selects the reader
    whose name contains PICO_JCVM_PCSC_READER, e.g. a chip ID."""

    def __init__(self, match: str):
        import ctypes
        self.c = ctypes
        self.lib = ctypes.CDLL("libpcsclite.so.1")
        self.ctx = ctypes.c_long()
        self._ok(self.lib.SCardEstablishContext(2, None, None, ctypes.byref(self.ctx)))
        size = ctypes.c_ulong(0)
        self._ok(self.lib.SCardListReaders(self.ctx, None, None, ctypes.byref(size)))
        buf = ctypes.create_string_buffer(size.value)
        self._ok(self.lib.SCardListReaders(self.ctx, None, buf, ctypes.byref(size)))
        names = [n.decode() for n in buf.raw.split(b"\0") if n]
        found = [n for n in names if match in n]
        if len(found) != 1:
            raise RuntimeError(f"reader match {match!r} -> {found}")
        self.reader = found[0]
        self.card = ctypes.c_long()
        proto = ctypes.c_ulong()
        self._ok(self.lib.SCardConnect(self.ctx, self.reader.encode(), 2, 3,
                                       ctypes.byref(self.card), ctypes.byref(proto)))
        sym = "g_rgSCardT1Pci" if proto.value == 2 else "g_rgSCardT0Pci"
        self.pci = ctypes.c_void_p.in_dll(self.lib, sym)
        self.pci = ctypes.addressof(self.pci)

    def _ok(self, rc: int) -> None:
        if rc:
            raise RuntimeError(f"PC/SC error 0x{rc & 0xffffffff:08X}")

    def exchange(self, _connection, command: bytes, label: str) -> bytes:
        c = self.c
        out = c.create_string_buffer(4096)
        n = c.c_ulong(len(out))
        self._ok(self.lib.SCardTransmit(self.card, c.c_void_p(self.pci), command,
                                        len(command), None, out, c.byref(n)))
        return out.raw[:n.value]

    def close(self) -> None:
        self.lib.SCardDisconnect(self.card, 0)
        self.lib.SCardReleaseContext(self.ctx)


def main() -> int:
    import contextlib
    import os
    match = os.environ.get("PICO_JCVM_PCSC_READER")
    if match:  # physical token: existing storage, default SCP03 key
        pcsc = Pcsc(match)
        vpcd.exchange = pcsc.exchange
        select = pcsc.exchange(None, bytes.fromhex("00A4040000"), "SELECT ISD")
        print(f"READER {pcsc.reader} SELECT sw={select[-2:].hex().upper()}")
        scp = vpcd.Scp03(None)
        scp.authenticate()
        session = contextlib.nullcontext((None, scp))
    else:
        session = empty_card_session("scp03-extended-vpcd")
    results = []
    with session as (connection, scp):
        r = extended(scp, 0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "ext GET STATUS")
        results.append(("A extended GET STATUS", r[-2:] in (b"\x90\x00", b"\x63\x10"), r))
        r = extended(scp, 0xE2, 0x00, 0x00, bytes(range(256)) + bytes(44), "ext STORE DATA")
        results.append(("B 300-byte extended command MAC ok",
                        r[-2:] not in (b"\x69\x82", b"\x67\x00"), r))
        r = extended(scp, 0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "bad length",
                     declared_extra=1)
        results.append(("C inconsistent extended length -> 6700", r[-2:] == b"\x67\x00", r))
        r = scp.command(0xF2, 0x80, 0x02, bytes.fromhex("4F00"), "short after 6700")
        results.append(("C session kept after 6700", r[-2:] in (b"\x90\x00", b"\x63\x10"), r))
        # A fresh INITIALIZE UPDATE leaves the channel unauthenticated.
        send = pcsc.exchange if match else vpcd.exchange
        send(connection, bytes.fromhex("8050000008") + bytes(8) + b"\x00", "INIT UPDATE")
        for label, apdu in (("ext GET DATA", "80CA9F7F000000"),
                            ("ext SELECT", "00A40400000005A000000151")):
            r = send(connection, bytes.fromhex(apdu), label)
            results.append((f"D unauthenticated {label} -> 6700", r[-2:] == b"\x67\x00", r))
    if match:
        pcsc.close()
    failures = 0
    for name, passed, response in results:
        print(f"TEST:{'PASS' if passed else 'FAIL'} {name} sw={response[-2:].hex().upper()}")
        failures += not passed
    print(f"TEST:SUMMARY pass={len(results) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
