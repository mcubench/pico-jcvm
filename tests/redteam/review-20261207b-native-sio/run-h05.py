#!/usr/bin/env python3
import os
import socket
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'build/review-20261207b-native-sio'
RUN_TAG = sys.argv[1] if len(sys.argv) > 1 else 'run'
H05 = BASE / 'h05'
sys.path.insert(0, str(ROOT / 'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio

EMULATOR = BASE / 'pc-current-sanitized/choupi'
ROM = BASE / 'pc-current-sanitized/flash'
CONTRACT = bytes.fromhex('A000000155000001')
SERVICE_AID = bytes.fromhex('A00000015500000201')
CLIENT_AID = bytes.fromhex('A00000015500000301')
original_exchange = vpcd.exchange

def logged_exchange(conn, raw, label):
    response = original_exchange(conn, raw, label)
    print(f'RAW_APDU stage={label} command={raw.hex().upper()} response={response.hex().upper()}', flush=True)
    return response
vpcd.exchange = logged_exchange

def cap(path):
    os.environ['SIO_CROSS_AID_INCLUDE_DESCRIPTOR'] = '1'
    print(f'CAP path={path} sha256={sha256(path.read_bytes()).hexdigest()}', flush=True)
    return sio.cap_components(path)

def select(conn, aid, label):
    return logged_exchange(conn, bytes((0, 0xA4, 4, 0, len(aid))) + aid, label)

def run_case(case, service_path):
    memory = BASE / f'h05-{RUN_TAG}-{case}.bin'
    memory.write_bytes(b'')
    Path(f'{memory}.cap-registry').unlink(missing_ok=True)
    emu_log = ROOT / f'artifacts/logs/review-20261207b-native-sio-h05-{RUN_TAG}-{case}-emulator.log'
    dummy = ROOT / 'build/tests/jcalgtest/algtest-v184-load-code.bin'
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', 0)); listener.listen(1)
        host, port = listener.getsockname()
        command = [str(ROOT / 'tools/env'), str(EMULATOR), '-m', str(memory), '-s',
                   '--vpcd', f'{host}:{port}', '--applet-aid', vpcd.EMPTY_CARD_AID.hex(),
                   '--package-id', '63', '--cap-code', str(dummy), '--rom-mask', str(ROM)]
        env = os.environ.copy()
        env['ASAN_OPTIONS'] = 'detect_leaks=0:halt_on_error=1:abort_on_error=1'
        env['UBSAN_OPTIONS'] = 'halt_on_error=1:print_stacktrace=1'
        with emu_log.open('wb') as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log, env=env)
        try:
            connection, _ = vpcd.accept_vpcd(listener, process, 30, emu_log, 'H05')
            with connection:
                connection.settimeout(20)
                vpcd.send_message(connection, b'\x01'); vpcd.send_message(connection, b'\x04')
                print(f'ATR={vpcd.receive_message(connection).hex().upper()}', flush=True)
                logged_exchange(connection, bytes.fromhex('00A4040000'), 'SELECT ISD setup')
                scp = vpcd.Scp03(connection); scp.authenticate()
                for item, label, aid in (
                    (cap(H05 / 'cap/contract/contract/javacard/contract.cap'), 'contract', None),
                    (cap(service_path), 'service', SERVICE_AID),
                    (cap(H05 / 'cap/client-exploit.cap'), 'client', CLIENT_AID),
                ):
                    response = vpcd.load_package(scp, item[0], item[1])
                    print(f'GP_LOAD case={case} package={label} response={response.hex().upper()}', flush=True)
                    if aid is not None:
                        response = vpcd.install_applet(scp, item[1], aid, aid)
                        print(f'GP_INSTALL case={case} package={label} response={response.hex().upper()}', flush=True)
                select(connection, CLIENT_AID, f'SELECT client {case}')
                for ins in range(0x50, 0x59):
                    logged_exchange(connection, bytes((0x80, ins, 0, 0, 0)), f'case={case} INS={ins:02X}')
                response = select(connection, bytes.fromhex('A000000151000000'), f'SELECT ISD health {case}')
                print(f'HEALTH case={case} response={response.hex().upper()}', flush=True)
        except Exception as exc:
            print(f'CASE_ERROR case={case} error={type(exc).__name__}:{exc}', flush=True)
        finally:
            if process.poll() is None: process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)
            print(f'EMULATOR case={case} exit={process.returncode}', flush=True)

print(f'HOST emulator={EMULATOR} emulator_sha256={sha256(EMULATOR.read_bytes()).hexdigest()} rom_sha256={sha256(ROM.read_bytes()).hexdigest()} apdu_timeout_s=20', flush=True)
for case, path in (
    ('normal-control', H05 / 'cap/service-global.cap'),
    ('short-declared-private-ref-actual', H05 / 'cap/service-short-ref.cap'),
    ('short-declared-global-ref-actual', H05 / 'cap/service-short-global.cap'),
    ('ref-declared-short-actual', H05 / 'cap/service-ref-short.cap'),
):
    run_case(case, path)
print('H05:RAW_COMPLETE cases=4 commands_per_case=12', flush=True)
