#!/usr/bin/env python3
from hashlib import sha256
import os
from pathlib import Path
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'build/review-20261207-rtk03-integrity'
sys.path.insert(0, str(ROOT / 'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio

items = []
for name, rel in (
    ('library', 'cap/lib/rtklib/javacard/rtklib.cap'),
    ('control', 'cap/control/rtkcontrol/javacard/rtkcontrol.cap'),
    ('attack', 'cap/attack/rtkattack/javacard/rtkattack.cap')):
    os.environ['SIO_CROSS_AID_INCLUDE_DESCRIPTOR'] = '1'
    item = sio.cap_components(BASE / rel)
    print(f'CAP {name} sha256={sha256((BASE / rel).read_bytes()).hexdigest()}', flush=True)
    items.append((name, item))

memory = BASE / 'vpcd.bin'
memory.write_bytes(b'')
Path(f'{memory}.cap-registry').unlink(missing_ok=True)
emulator = ROOT / 'build/review-redteam-global01/pc-max/choupi'
rom = ROOT / 'build/review-redteam-global01/pc-max/flash'
print(f'HOST emulator_sha256={sha256(emulator.read_bytes()).hexdigest()} rom_sha256={sha256(rom.read_bytes()).hexdigest()}', flush=True)
log_path = ROOT / 'artifacts/logs/review-20261207-rtk03-integrity-emulator.log'
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    command = [str(ROOT / 'tools/env'), str(emulator), '-m', str(memory), '-s', '--vpcd',
               f'127.0.0.1:{listener.getsockname()[1]}', '--applet-aid', vpcd.EMPTY_CARD_AID.hex(),
               '--package-id', '63', '--cap-code', str(ROOT / 'build/tests/jcalgtest/algtest-v184-load-code.bin'),
               '--rom-mask', str(rom)]
    with log_path.open('wb') as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
    try:
        connection, _ = vpcd.accept_vpcd(listener, process, 60, log_path, 'rtk03-integrity')
        connection.settimeout(30)
        with connection:
            vpcd.send_message(connection, b'\x01')
            vpcd.send_message(connection, b'\x04')
            assert vpcd.receive_message(connection) == bytes.fromhex('3B800181')
            assert vpcd.exchange(connection, bytes.fromhex('00A4040000'), 'SELECT ISD')[-2:] == b'\x90\x00'
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            for name, item in items:
                response = vpcd.load_package(scp, item[0], item[1])
                print(f'LOAD {name} response={response.hex().upper()}', flush=True)
                if item[2]:
                    response = vpcd.install_applet(scp, item[1], item[2][0], item[2][0])
                    print(f'INSTALL {name} response={response.hex().upper()}', flush=True)
            def apdu(aid, ins, label):
                select = bytes((0, 0xA4, 4, 0, len(aid))) + aid
                assert vpcd.exchange(connection, select, f'SELECT {label}')[-2:] == b'\x90\x00'
                command = bytes((0x80, ins, 0, 0, 0))
                response = vpcd.exchange(connection, command, label)
                print(f'ORACLE {label} command={command.hex().upper()} response={response.hex().upper()}', flush=True)
                return response
            before = apdu(bytes.fromhex('A00000015300000301'), 0x30, 'library before')
            attack = apdu(bytes.fromhex('A00000015300000201'), 0x30, 'unrelated store')
            after = apdu(bytes.fromhex('A00000015300000301'), 0x31, 'library after')
            assert before == bytes.fromhex('039000'), before.hex()
            assert attack == bytes.fromhex('C3039000'), attack.hex()
            assert after == bytes.fromhex('009000'), after.hex()
            print('RTK03:INTEGRITY_REPRODUCED before=T-identical-and-T-type after=not-original-and-not-T', flush=True)
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
