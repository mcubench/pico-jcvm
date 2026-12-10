#!/usr/bin/env python3
"""REV6-B6: unsupported CLA bytes are rejected on the physical CCID path.

Logical channels (6881), command chaining (6884) and invalid CLA bytes
(6E00) are refused without reaching the card manager, and a supported GP
exchange (ISD SELECT, CPLC GET DATA and SCP03 authentication) still works
afterwards.
"""

from __future__ import annotations

import argparse
import sys

from physical_get_status_le import Pcsc, Scp03

ISD_SELECT = bytes.fromhex("00A4040008A000000151000000")
CASES = (
    ("logical channel 1", "01A4040008A000000151000000", "6881"),
    ("further-interindustry channel 5", "4180CA9F7F00", "6881"),
    ("command chaining", "10CA9F7F00", "6884"),
    # 0x40-0x7F always encodes channel 4 or higher, so 6881 wins over chaining.
    ("further-interindustry chaining", "70CA9F7F00", "6881"),
    ("invalid CLA FF", "FFCA9F7F00", "6E00"),
    ("reserved CLA 20", "20CA9F7F00", "6E00"),
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", required=True)
    args = parser.parse_args()
    pcsc = Pcsc()
    failures = 0
    passes = 0

    def expect(label: str, response: bytes, status: str) -> None:
        nonlocal failures, passes
        if response[-2:].hex().upper() == status:
            passes += 1
            print(f"TEST:PASS {label} sw={status}")
        else:
            failures += 1
            print(f"TEST:FAIL {label}: expected {status}, got {response.hex().upper()}")

    try:
        pcsc.connect(args.reader)
        expect("ISD SELECT before", pcsc.transmit(ISD_SELECT), "9000")
        for label, command, status in CASES:
            expect(label, pcsc.transmit(bytes.fromhex(command)), status)
            expect(f"ISD SELECT after {label}", pcsc.transmit(ISD_SELECT), "9000")
        expect("CPLC GET DATA", pcsc.transmit(bytes.fromhex("80CA9F7F00")), "9000")
        Scp03(pcsc).authenticate()
        passes += 1
        print("TEST:PASS SCP03 authentication after rejected CLAs")
    except RuntimeError as error:
        failures += 1
        print(f"TEST:FAIL {error}")
    finally:
        pcsc.close()
    print(f"TEST:SUMMARY pass={passes} fail={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
