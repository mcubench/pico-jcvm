#!/usr/bin/env python3
import os,socket,subprocess,sys
from hashlib import sha256
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
BASE=ROOT/'build/review-20261207b-native-sio'
sys.path.insert(0,str(ROOT/'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
emulator=BASE/'pc-current-sanitized/choupi'; rom=BASE/'pc-current-sanitized/flash'
cap=BASE/'h02/h02-load-code.bin'; memory=BASE/'h02-runtime.bin'
memory.write_bytes(b''); Path(f'{memory}.cap-registry').unlink(missing_ok=True)
log=ROOT/'artifacts/logs/review-20261207b-native-sio-h02-emulator.log'
print(f'HOST emulator_sha256={sha256(emulator.read_bytes()).hexdigest()} rom_sha256={sha256(rom.read_bytes()).hexdigest()} cap_sha256={sha256(cap.read_bytes()).hexdigest()}',flush=True)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
 listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('127.0.0.1',0)); listener.listen(1)
 host,port=listener.getsockname()
 cmd=[str(ROOT/'tools/env'),str(emulator),'-m',str(memory),'-s','--vpcd',f'{host}:{port}',
      '--applet-aid','A0000001510000006401','--package-id','63','--cap-code',str(cap),
      '--install','-s','--rom-mask',str(rom)]
 env=os.environ.copy(); env['ASAN_OPTIONS']='detect_leaks=0:halt_on_error=1:abort_on_error=1'; env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
 with log.open('wb') as out: process=subprocess.Popen(cmd,cwd=ROOT,stdout=out,stderr=out,env=env)
 try:
  conn,_=vpcd.accept_vpcd(listener,process,30,log,'H02')
  with conn:
   conn.settimeout(20); vpcd.send_message(conn,b'\x01'); vpcd.send_message(conn,b'\x04')
   print(f'ATR={vpcd.receive_message(conn).hex().upper()}',flush=True)
   aid=bytes.fromhex('A0000001510000006401'); raw=bytes((0,0xA4,4,0,len(aid)))+aid
   response=vpcd.exchange(conn,raw,'H02 select')
   print(f'RAW_APDU stage=H02_select command={raw.hex().upper()} response={response.hex().upper()}',flush=True)
   for ins in (0x40,0x41,0x42,0x43,0x44,0x40,0x42):
    raw=bytes((0x80,ins,0,0,3)); response=vpcd.exchange(conn,raw,f'H02 INS={ins:02X}')
    print(f'RAW_APDU stage=H02_INS_{ins:02X} command={raw.hex().upper()} response={response.hex().upper()}',flush=True)
   raw=bytes.fromhex('00A4040000'); response=vpcd.exchange(conn,raw,'H02 health')
   print(f'RAW_APDU stage=H02_health command={raw.hex().upper()} response={response.hex().upper()}',flush=True)
 finally:
  if process.poll() is None: process.terminate()
  try: process.wait(timeout=10)
  except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
  print(f'EMULATOR exit={process.returncode}',flush=True)
