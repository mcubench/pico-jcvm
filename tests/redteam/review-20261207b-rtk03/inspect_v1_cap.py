#!/usr/bin/env python3
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

BASE = (Path(__file__).resolve().parents[3] / 'build/review-20261207b-rtk03/v1')
CAPS = {
    'library_T': BASE / 'cap/lib/rtklib/javacard/rtklib.cap',
    'attack_U': BASE / 'cap/attack/rtkattack/javacard/rtkattack.cap',
    'control': BASE / 'cap/control/rtkcontrol/javacard/rtkcontrol.cap',
}

def component(archive, name):
    member = next(n for n in archive.namelist() if n.endswith('/' + name + '.cap'))
    raw = archive.read(member)
    assert raw[0] == {'ConstantPool': 5, 'Method': 7, 'Class': 6, 'Field': 10}[name]
    assert int.from_bytes(raw[1:3], 'big') == len(raw) - 3
    return raw

entries = {}
for label, path in CAPS.items():
    with ZipFile(path) as archive:
        cp = component(archive, 'ConstantPool')
        method = component(archive, 'Method')
        cls = component(archive, 'Class')
        names = archive.namelist()
        field_name = next((n for n in names if n.endswith('/Field.cap')), None)
        field = archive.read(field_name) if field_name else b''
    count = int.from_bytes(cp[3:5], 'big')
    assert len(cp) == 5 + count * 4 and count > 8
    entry = cp[37:41]
    entries[label] = entry
    print(f'CAP {label} path={path}', flush=True)
    print(f'CAP {label} sha256={sha256(path.read_bytes()).hexdigest()}', flush=True)
    print(f'CP {label} count={count} entry8_hex={entry.hex().upper()} tag=0x{entry[0]:02X} payload_hex={entry[1:].hex().upper()}', flush=True)
    print(f'COMPONENT {label} Class.hex={cls.hex().upper()} Field.hex={field.hex().upper()}', flush=True)
    if label == 'library_T':
        creation = b'\x91\x00\x08'
        construction = b'\x8f\x00\x08'
        assert creation in method and construction in method
        print(f'BYTECODE library anewarray={creation.hex().upper()} new={construction.hex().upper()}', flush=True)
    elif label == 'attack_U':
        cast = b'\x94\x0e\x00\x08'
        instance = b'\x95\x00\x00\x08'
        creation = b'\x91\x00\x08'
        assert cast in method and instance in method and creation in method
        print(f'BYTECODE attack checkcast={cast.hex().upper()} instanceof={instance.hex().upper()} anewarray={creation.hex().upper()}', flush=True)
assert entries['library_T'][0] == entries['attack_U'][0] == 1
print('CP_PROOF:PASS emitted library T and attacker U classRef entries both use tag=01 at numeric CP operand 0008; raw Class/Field components printed above; internal class numbers may differ; no CAP byte mutation', flush=True)
