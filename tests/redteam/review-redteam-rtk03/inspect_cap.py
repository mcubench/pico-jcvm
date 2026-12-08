#!/usr/bin/env python3
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

BASE = Path(__file__).resolve().parents[3] / "build/review-redteam-rtk03"
CAPS = {
    "library T": BASE / "cap/lib/rtklib/javacard/rtklib.cap",
    "attack U": BASE / "cap/attack/rtkattack/javacard/rtkattack.cap",
    "control T": BASE / "cap/control/rtkcontrol/javacard/rtkcontrol.cap",
}


def component(archive: ZipFile, name: str) -> bytes:
    member = next(n for n in archive.namelist() if n.endswith("/" + name + ".cap"))
    raw = archive.read(member)
    size = int.from_bytes(raw[1:3], "big")
    assert raw[0] == {"ConstantPool": 5, "Method": 7}[name]
    assert size == len(raw) - 3
    return raw


def inspect(label: str, path: Path) -> None:
    with ZipFile(path) as archive:
        cp = component(archive, "ConstantPool")
        method = component(archive, "Method")
    count = int.from_bytes(cp[3:5], "big")
    assert len(cp) == 5 + count * 4 and count > 8
    entry = cp[5 + 8 * 4:5 + 9 * 4]
    cast = b"\x94\x0e\x00\x08"
    print(f"CAP {label} path={path}")
    print(f"CAP {label} sha256={sha256(path.read_bytes()).hexdigest()}")
    print(f"CAP {label} ConstantPool.hex={cp.hex().upper()}")
    print(f"CAP {label} CP[0x0008].hex={entry.hex().upper()}")
    if label == "library T":
        creation = b"\x91\x00\x08"
        assert creation in method
        print(f"BYTECODE library anewarray operand=0008 encoding={creation.hex().upper()}")
    else:
        assert cast in method
        instanceof = b"\x95\x00\x00\x08"
        assert instanceof in method
        print(f"BYTECODE {label} checkcast atype=0E operand=0008 encoding={cast.hex().upper()}")
        print(f"BYTECODE {label} instanceof atype=00 operand=0008 encoding={instanceof.hex().upper()}")


for label, cap in CAPS.items():
    inspect(label, cap)
print("CP_PROOF:PASS library T, attacker U, and control T all use numeric CP operand 0x0008; no CAP mutation")
