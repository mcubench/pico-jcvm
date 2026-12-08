#!/usr/bin/env python3
import os,socket,subprocess,sys
from hashlib import sha256
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]; BASE=ROOT/'build/review-20261207b-native-sio'
sys.path.insert(0,str(ROOT/'tests/integration')); import pc_vpcd_multipackage_test as vpcd
emulator=BASE/'pc-current-sanitized/choupi'; rom=BASE/'pc-current-sanitized/flash'; cap=BASE/'native-load-code.bin'; memory=BASE/'native-runtime.bin'
memory.write_bytes(b''); Path(f'{memory}.cap-registry').unlink(missing_ok=True)
log=ROOT/'artifacts/logs/review-20261207b-native-sio-native-emulator.log'
print(f'HOST emulator_sha256={sha256(emulator.read_bytes()).hexdigest()} rom_sha256={sha256(rom.read_bytes()).hexdigest()} cap_sha256={sha256(cap.read_bytes()).hexdigest()}',flush=True)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
 listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('127.0.0.1',0)); listener.listen(1); host,port=listener.getsockname()
 aid='A000000158000001'
 cmd=[str(ROOT/'tools/env'),str(emulator),'-m',str(memory),'-s','--vpcd',f'{host}:{port}','--applet-aid',aid,
      '--package-id','63','--cap-code',str(cap),'--install','-s','--rom-mask',str(rom)]
 env=os.environ.copy(); env['ASAN_OPTIONS']='detect_leaks=0:halt_on_error=1:abort_on_error=1'; env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
 with log.open('wb') as out: process=subprocess.Popen(cmd,cwd=ROOT,stdout=out,stderr=out,env=env)
 try:
  conn,_=vpcd.accept_vpcd(listener,process,30,log,'native matrix')
  with conn:
   conn.settimeout(20); vpcd.send_message(conn,b'\x01'); vpcd.send_message(conn,b'\x04'); print(f'ATR={vpcd.receive_message(conn).hex().upper()}',flush=True)
   aid_b=bytes.fromhex(aid)
   stages=[('select',bytes((0,0xA4,4,0,len(aid_b)))+aid_b),('baseline',bytes.fromhex('8010000000')),
    ('util',bytes.fromhex('8020000000')),('apdu-receive-control',bytes.fromhex('803000000401020304')),
    ('apdu-receive-negative',bytes.fromhex('803300000401020304')),
    ('apdu-receive-high',bytes.fromhex('803400000401020304')),
    ('apdu-length',bytes.fromhex('8031000000')),('apdu-send',bytes.fromhex('8032000000')),
    ('reuse-after-apdu',bytes.fromhex('8010000000')),('pin',bytes.fromhex('8040000000')),
    ('reuse-after-pin',bytes.fromhex('8010000000')),('random-key',bytes.fromhex('8050000000')),
    ('reuse-after-random-key',bytes.fromhex('8010000000')),('cipher',bytes.fromhex('8060000000')),
    ('reuse-after-cipher',bytes.fromhex('8010000000')),('health',bytes.fromhex('00A4040000'))]
   for stage,raw in stages:
    response=vpcd.exchange(conn,raw,'native '+stage)
    print(f'RAW_APDU stage={stage} command={raw.hex().upper()} response={response.hex().upper()}',flush=True)
 finally:
  if process.poll() is None: process.terminate()
  try: process.wait(timeout=10)
  except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
  print(f'EMULATOR exit={process.returncode}',flush=True)
