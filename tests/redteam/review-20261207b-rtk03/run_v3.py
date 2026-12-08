#!/usr/bin/env python3
from hashlib import sha256
import os
from pathlib import Path
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'build/review-20261207b-rtk03/v3'
sys.path.insert(0, str(ROOT / 'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio

real_exchange = vpcd.exchange
def logged_exchange(connection, command, label):
    response = real_exchange(connection, command, label)
    print(f'APDU label={label} command={command.hex().upper()} response={response.hex().upper()}', flush=True)
    return response
vpcd.exchange = logged_exchange

emulator = Path(os.environ['RTK03_EMULATOR'])
rom = Path(os.environ['RTK03_ROM'])
label = os.environ['RTK03_LABEL']
memory = BASE / f'vpcd-{label}.bin'
memory.write_bytes(b'')
Path(f'{memory}.cap-registry').unlink(missing_ok=True)
items = []
for name, rel in (
    ('library', 'cap/lib/rtklib/javacard/rtklib.cap'),
    ('control', 'cap/control/rtkcontrol/javacard/rtkcontrol.cap'),
    ('attack', 'cap/attack/rtkattack/javacard/rtkattack.cap')):
    os.environ['SIO_CROSS_AID_INCLUDE_DESCRIPTOR'] = '0' if name == 'library' and os.environ.get('RTK03_OMIT_LIBRARY_DESCRIPTOR') == '1' else '1'
    item = sio.cap_components(BASE / rel)
    print(f'CAP {name} path={BASE / rel} sha256={sha256((BASE / rel).read_bytes()).hexdigest()} descriptor_included={os.environ["SIO_CROSS_AID_INCLUDE_DESCRIPTOR"]}', flush=True)
    items.append((name, item))
print(f'HOST label={label} emulator={emulator} emulator_sha256={sha256(emulator.read_bytes()).hexdigest()} rom={rom} rom_sha256={sha256(rom.read_bytes()).hexdigest()}', flush=True)
log_path = ROOT / f'artifacts/logs/review-20261207b-rtk03-{label}-emulator.log'
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    command = [str(ROOT / 'tools/env'), str(emulator), '-m', str(memory), '-s', '--vpcd',
               f'127.0.0.1:{listener.getsockname()[1]}', '--applet-aid', vpcd.EMPTY_CARD_AID.hex(),
               '--package-id', '63', '--cap-code', str(ROOT / 'build/tests/jcalgtest/algtest-v184-load-code.bin'),
               '--rom-mask', str(rom)]
    print(f'COMMAND {command!r} outer_timeout_s=180 connect_timeout_s=60 apdu_timeout_s=30 terminate_timeout_s=30', flush=True)
    with log_path.open('wb') as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
    try:
        connection, _ = vpcd.accept_vpcd(listener, process, 60, log_path, label)
        connection.settimeout(30)
        with connection:
            vpcd.send_message(connection, b'\x01')
            vpcd.send_message(connection, b'\x04')
            print(f'VPCD ATR={vpcd.receive_message(connection).hex().upper()}', flush=True)
            assert vpcd.exchange(connection, bytes.fromhex('00A4040000'), 'SELECT ISD')[-2:] == b'\x90\x00'
            scp = vpcd.Scp03(connection)
            scp.authenticate()
            for name, item in items:
                response = vpcd.load_package(scp, item[0], item[1])
                print(f'LOAD {name} response={response.hex().upper()}', flush=True)
                if item[2]:
                    response = vpcd.install_applet(scp, item[1], item[2][0], item[2][0])
                    print(f'INSTALL {name} response={response.hex().upper()}', flush=True)
            status_data, statuses = vpcd.get_status_pages(scp, 0x80)
            assert statuses == [0x9000], statuses
            print(f'GP_STATUS data={status_data.hex().upper()} statuses={statuses}', flush=True)
            def apdu(aid, command, label):
                select = bytes((0, 0xA4, 4, 0, len(aid))) + aid
                assert vpcd.exchange(connection, select, f'SELECT {label}')[-2:] == b'\x90\x00'
                return vpcd.exchange(connection, command, label)
            lib = bytes.fromhex('A00000015300000101')
            control = bytes.fromhex('A00000015300000301')
            attack = bytes.fromhex('A00000015300000201')
            baseline = apdu(control, bytes.fromhex('8030000000'), 'CONTROL_BASELINE')
            assert baseline == bytes.fromhex('00031234C103000300019000'), baseline.hex()
            print('CONTROL:REPAIRED initialized=0x0003 private=0x1234 same_type=C103 restored=0x0003 retained_identity=1', flush=True)
            negative_before = apdu(control, bytes.fromhex('8034000000'), 'CONTROL_NEGATIVE_BEFORE')
            same_type_before = apdu(attack, bytes.fromhex('8032000000'), 'ATTACK_SAME_TYPE_BEFORE')
            attack_result = apdu(attack, bytes.fromhex('8030000000'), 'ATTACK_UNRELATED_STORE')
            state_after = apdu(control, bytes.fromhex('8031000000'), 'CONTROL_STATE_AFTER')
            private_read = apdu(control, bytes.fromhex('8032000000'), 'CONTROL_PRIVATE_READ')
            private_write = apdu(control, bytes.fromhex('8033000002A6B700'), 'CONTROL_PRIVATE_WRITE')
            independent_read = apdu(attack, bytes.fromhex('8031000000'), 'ATTACK_INDEPENDENT_READ')
            same_type_after = apdu(attack, bytes.fromhex('8032000000'), 'ATTACK_SAME_TYPE_AFTER')
            negative_after = apdu(control, bytes.fromhex('8034000000'), 'CONTROL_NEGATIVE_AFTER')
            next_valid = apdu(control, bytes.fromhex('8034000000'), 'NEXT_VALID_CONTROL')
            print(f'RTK03_RESULT baseline={baseline.hex().upper()} negative_before={negative_before.hex().upper()} same_type_before={same_type_before.hex().upper()} attack={attack_result.hex().upper()} state_after={state_after.hex().upper()} private_read={private_read.hex().upper()} private_write={private_write.hex().upper()} independent_read={independent_read.hex().upper()} same_type_after={same_type_after.hex().upper()} negative_after={negative_after.hex().upper()} next_valid={next_valid.hex().upper()}', flush=True)
            selected = vpcd.exchange(connection, bytes.fromhex('00A4040000'), 'FINAL SELECT ISD')
            print(f'FINAL_HEALTH select_isd={selected.hex().upper()}', flush=True)
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        print(f'EMULATOR exit={process.returncode}', flush=True)
