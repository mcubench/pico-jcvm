#!/usr/bin/env python3
"""Gap G4 compatibility: LOAD-time control-flow validation accepts real CAPs.

LOADs every CAP fixture (JCAlgTest 1.8.2/1.8.4/1.8.5/1.8.6 and the 48 API
suite CAPs), with and without the Descriptor component as GPPro omits it by
default, then deletes the package. Any LOAD rejection is a failure. Build the
max_crypto PC VM first.
"""

from __future__ import annotations

import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
import pc_vpcd_multipackage_test as vpcd  # noqa: E402
from cap_package_method_ref_vpcd_test import empty_card_session  # noqa: E402


def cap_code(path: Path, include_descriptor: bool) -> tuple[bytes, bytes]:
    with ZipFile(path) as cap:
        header = next(n for n in cap.namelist() if n.endswith("/Header.cap"))
        folder = header.rsplit("/", 1)[0]
        code = b"".join(
            cap.read(f"{folder}/{name}.cap") for name in vpcd.COMPONENTS
            if f"{folder}/{name}.cap" in cap.namelist()
            and (include_descriptor or name != "Descriptor"))
        header_bytes = cap.read(header)
    return code, header_bytes[13:13 + header_bytes[12]]


def main() -> int:
    caps = sorted((ROOT / "tests/fixtures/external").rglob("*.cap"))
    failures = 0
    with empty_card_session("control-flow-compat-vpcd") as (_connection, scp):
        for path in caps:
            for include_descriptor in (True, False):
                code, package_aid = cap_code(path, include_descriptor)
                label = f"{path.relative_to(ROOT)} descriptor={int(include_descriptor)}"
                response = vpcd.load_package(scp, code, package_aid,
                                             (0x9000, 0x6310, 0x6A80, 0x6985,
                                              0x6A84, 0x6F00))
                ok = response[-2:] in (b"\x90\x00", b"\x63\x10")
                print(f"TEST:{'PASS' if ok else 'FAIL'} LOAD {label} "
                      f"sw={response[-2:].hex().upper()}", flush=True)
                failures += not ok
                if ok:
                    vpcd.delete_object(scp, package_aid, True,
                                       f"DELETE {package_aid.hex()}")
    print(f"TEST:SUMMARY pass={2 * len(caps) - failures} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
