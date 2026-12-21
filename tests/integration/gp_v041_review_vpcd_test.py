#!/usr/bin/env python3
"""Regressions for the v0.4.1 independent security review (2026-12-20).

docs/reviews/security_v0.4.1_20261220.md, card-manager findings:
  F-02  extended commands under C-DECRYPTION up to the declared 1022 bytes
  F-03  SSD DAP key (PUT KEY P2=01) needs C-DECRYPTION (GP-02)
  F-06  the ISD cannot delete a Mandated-DAP SSD (user decision 2026-12-20)
  I-01  segmented (61xx) responses keep their data under R-MAC
  I-02  an extended Le limits card-manager response data
  I-03  re-SELECT of the ISD ends its secure channel (emulator = firmware)
  I-05  a pending INSTALL [for load] / LOAD ends with its secure channel
Runs on the PC emulator (build/choupi-pc, max_crypto) on a private port.
"""
from __future__ import annotations

import argparse
import sys
from itertools import product

from gp_card_vpcd import (CAP_PACKAGE, ISD_AID, PRIV_DAP, PRIV_MANDATED_DAP, Scp,
                          dap_private_key, dap_public_key_data, emulator,
                          install_for_load, load_blocks, load_file_body,
                          ssd_install_data, sw)

DAP_SD = bytes.fromhex("060606060606")
MANDATED_SD = bytes.fromhex("050505050505")
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"TEST:{'PASS' if ok else 'FAIL'} {name}{(' ' + detail) if detail else ''}",
          flush=True)


def isd_session(card, level: int = 0x01) -> Scp:
    assert sw(card.select(ISD_AID)) == 0x9000
    scp = Scp(card)
    assert sw(scp.open(level)) == 0x9000, "ISD authentication failed"
    return scp


def package_listed(scp: Scp) -> bool:
    r = scp.cmd(0xF2, 0x20, 0x02, b"\x4F\x00", "GET STATUS packages")
    data = scp.unwrap(r) or b""
    return CAP_PACKAGE in data


def f03_dap_key_needs_cdec(card) -> None:
    isd = isd_session(card, 0x03)
    r = isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(DAP_SD, PRIV_DAP), "INSTALL SSD (DAP)")
    assert sw(r) == 0x9000, r.hex()
    key = dap_public_key_data(dap_private_key())
    card.select(DAP_SD)
    ssd = Scp(card)
    ssd.open(0x01)
    r = ssd.cmd(0xD8, 0x00, 0x01, key, "PUT KEY DAP at C-MAC")
    check("F-03 SSD PUT KEY P2=01 at C-MAC only is refused with 6982",
          sw(r) == 0x6982, f"sw={sw(r):04X}")
    card.select(DAP_SD)
    ssd = Scp(card)
    ssd.open(0x03)
    r = ssd.cmd(0xD8, 0x00, 0x01, key[:-1], "truncated DAP key")
    check("GP-05 truncated DAP key refused before same-session retry",
          sw(r) == 0x6A80, f"sw={sw(r):04X}")
    r = ssd.cmd(0xD8, 0x00, 0x01, key, "PUT KEY DAP at C-DECRYPTION")
    check("F-03 SSD PUT KEY P2=01 at C-DECRYPTION is accepted",
          sw(r) == 0x9000, f"sw={sw(r):04X}")


def f02_extended_cdec(card) -> None:
    for level, plain in product((0x03, 0x13, 0x33), (239, 240, 500, 1005)):
        isd = isd_session(card, level)
        # STORE DATA is not implemented: a decrypted command reaches the
        # dispatcher and answers 6D00; a refused decryption answers 6982.
        r = isd.cmd(0xE2, 0x90, 0x00, bytes((i * 7) & 0xFF for i in range(plain)),
                    f"extended STORE DATA {plain}", extended=True, le=b"\x00\x00")
        status = isd.cmd(0xF2, 0x80, 0x02, b"\x4F\x00", "GET STATUS")
        alive = sw(status) == 0x9000 and bool(isd.unwrap(status))
        check(f"F-02 extended C-DECRYPTION level={level:02X} plaintext={plain} reaches the dispatcher",
              sw(r) == 0x6D00 and alive, f"sw={sw(r):04X} session_alive={alive}")


def i05_pending_load_ends_with_channel(card) -> None:
    isd = isd_session(card, 0x01)
    body = load_file_body()
    r = install_for_load(isd)
    assert sw(r) == 0x9000, r.hex()
    r = load_blocks(isd, body, first=0, count=1)
    assert sw(r) == 0x9000, r.hex()
    isd = isd_session(card, 0x01)  # SELECT ends the session that started the load
    r = load_blocks(isd, body, first=1)
    listed = package_listed(isd)
    check("I-05 a LOAD cannot resume after its secure channel ended",
          sw(r) != 0x9000 and not listed, f"sw={sw(r):04X} listed={listed}")


def i01_rmac_segmented(card) -> None:
    isd = isd_session(card, 0x13)
    full = isd.cmd(0xCA, 0x2F, 0x00, bytes.fromhex("5C00"), "GET DATA 2F00 Le=00")
    expected = isd.unwrap(full)
    apdu = isd.build(0xCA, 0x2F, 0x00, bytes.fromhex("5C00"), le=b"\x10")
    first = card.x(apdu, "GET DATA 2F00 Le=10")
    stream = first[:-2]
    status = first[-2:]
    guard = 0
    while status[0] == 0x61 and guard < 8:
        nxt = card.x(bytes((0x00, 0xC0, 0, 0, status[1])), "GET RESPONSE")
        stream += nxt[:-2]
        status = nxt[-2:]
        guard += 1
    data = isd.unwrap(stream + status)
    check("I-01 segmented response under R-MAC keeps all data and its R-MAC",
          expected is not None and data == expected and first[-2] == 0x61,
          f"first_sw={sw(first):04X} final_sw={int.from_bytes(status, 'big'):04X} "
          f"got={None if data is None else data.hex()} want={None if expected is None else expected.hex()}")


def i02_extended_le(card) -> None:
    isd = isd_session(card, 0x01)
    r = isd.cmd(0xCA, 0x2F, 0x00, bytes.fromhex("5C00"), "GET DATA 2F00 case 4E Le=0004",
                extended=True, le=b"\x00\x04")
    check("I-02 extended Le=0004 limits GET DATA to 4 bytes, the rest via 61xx",
          len(r) - 2 == 4 and r[-2] == 0x61, f"len={len(r) - 2} sw={sw(r):04X}")
    r = isd.cmd(0xF2, 0x80, 0x02, b"\x4F\x00", "GET STATUS ISD case 4E Le=0004",
                extended=True, le=b"\x00\x04")
    check("I-02 extended Le=0004 too small for a GET STATUS entry answers 6700",
          r == b"\x67\x00", f"response={r.hex()}")
    r = isd.cmd(0xF2, 0x80, 0x02, b"\x4F\x00", "GET STATUS ISD case 4E Le=0000",
                extended=True, le=b"\x00\x00")
    check("I-02 extended Le=0000 returns the whole response", sw(r) == 0x9000,
          f"sw={sw(r):04X}")


def i03_reselect_isd_ends_channel(card) -> None:
    isd = isd_session(card, 0x01)
    card.select(ISD_AID, "re-SELECT ISD")
    r = isd.cmd(0xF2, 0x80, 0x02, b"\x4F\x00", "old-session GET STATUS")
    check("I-03 re-SELECT of the ISD ends its secure channel", sw(r) == 0x6982,
          f"sw={sw(r):04X}")
    isd = isd_session(card, 0x01)
    r = card.x(bytes.fromhex("00A40400000008") + ISD_AID + b"\x00\x00", "extended SELECT")
    alive = sw(isd.cmd(0xF2, 0x80, 0x02, b"\x4F\x00", "GET STATUS")) == 0x9000
    check("I-03 extended SELECT on an open channel answers 6700 and keeps it",
          sw(r) == 0x6700 and alive, f"sw={sw(r):04X} alive={alive}")


def f06_mandated_sd_not_deletable(card) -> None:
    isd = isd_session(card, 0x03)
    r = isd.cmd(0xE6, 0x0C, 0x00, ssd_install_data(MANDATED_SD, PRIV_MANDATED_DAP),
                "INSTALL SSD (Mandated DAP)")
    assert sw(r) == 0x9000, r.hex()
    r = isd.cmd(0xE4, 0x00, 0x00, b"\x4F" + bytes((len(MANDATED_SD),)) + MANDATED_SD,
                "DELETE Mandated-DAP SSD")
    check("F-06 the ISD cannot delete a Mandated-DAP SSD", sw(r) == 0x6985,
          f"sw={sw(r):04X}")
    still = sw(card.select(MANDATED_SD, "SELECT Mandated-DAP SSD")) == 0x9000
    check("F-06 the Mandated-DAP SSD is still present", still)
    isd = isd_session(card, 0x01)
    r = install_for_load(isd)
    if sw(r) == 0x9000:
        r = load_blocks(isd, load_file_body())
    check("F-06 an unsigned load is still refused", sw(r) == 0x6982, f"sw={sw(r):04X}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    # The Mandated-DAP SSD cannot be removed, so it runs on its own card.
    for case in (f03_dap_key_needs_cdec, f02_extended_cdec, i05_pending_load_ends_with_channel,
                 i01_rmac_segmented, i02_extended_le, i03_reselect_isd_ends_channel,
                 f06_mandated_sd_not_deletable):
        with emulator(args.verbose) as card:
            try:
                case(card)
            except Exception as error:  # a crash or protocol error is a failure
                check(f"{case.__name__} completed", False, repr(error))
    failed = sum(1 for _, ok, _ in results if not ok)
    print(f"TEST:SUMMARY pass={len(results) - failed} fail={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
