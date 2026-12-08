#!/usr/bin/env python3
import os,socket,subprocess,sys
from hashlib import sha256
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]; BASE=ROOT/'build/review-20261207b-native-sio'
sys.path.insert(0,str(ROOT/'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio
EMULATOR=BASE/'pc-current-sanitized/choupi'; ROM=BASE/'pc-current-sanitized/flash'
CAP=BASE/'nested-cap'; memory=BASE/'nested-runtime.bin'
memory.write_bytes(b''); Path(f'{memory}.cap-registry').unlink(missing_ok=True)
log=ROOT/'artifacts/logs/review-20261207b-native-sio-nested-emulator.log'
CLIENT=bytes.fromhex('A00000015700000101'); ISD=bytes.fromhex('A000000151000000')
original_exchange=vpcd.exchange
def exchange(conn,raw,label):
 response=original_exchange(conn,raw,label)
 print(f'RAW_APDU stage={label} command={raw.hex().upper()} response={response.hex().upper()}',flush=True)
 return response
vpcd.exchange=exchange
def select(conn,aid,label):
 return exchange(conn,bytes((0,0xA4,4,0,len(aid)))+aid,label)
def component(path):
 os.environ['SIO_CROSS_AID_INCLUDE_DESCRIPTOR']='1'
 print(f'CAP path={path} sha256={sha256(path.read_bytes()).hexdigest()}',flush=True)
 return sio.cap_components(path)
print(f'HOST emulator_sha256={sha256(EMULATOR.read_bytes()).hexdigest()} rom_sha256={sha256(ROM.read_bytes()).hexdigest()} apdu_timeout_s=20 max_stages=22',flush=True)
failures=[]
def expect(stage,response,wanted):
 ok=response.hex().upper()==wanted
 print(f'EXPECT stage={stage} actual={response.hex().upper()} expected={wanted} result={"PASS" if ok else "FAIL"}',flush=True)
 if not ok: failures.append(stage)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
 listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('127.0.0.1',0)); listener.listen(1); host,port=listener.getsockname()
 dummy=ROOT/'build/tests/jcalgtest/algtest-v184-load-code.bin'
 command=[str(ROOT/'tools/env'),str(EMULATOR),'-m',str(memory),'-s','--vpcd',f'{host}:{port}',
   '--applet-aid',vpcd.EMPTY_CARD_AID.hex(),'--package-id','63','--cap-code',str(dummy),'--rom-mask',str(ROM)]
 env=os.environ.copy(); env['ASAN_OPTIONS']='detect_leaks=0:halt_on_error=1:abort_on_error=1'; env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
 with log.open('wb') as out: process=subprocess.Popen(command,cwd=ROOT,stdout=out,stderr=out,env=env)
 try:
  conn,_=vpcd.accept_vpcd(listener,process,30,log,'nested SIO')
  with conn:
   conn.settimeout(20); vpcd.send_message(conn,b'\x01'); vpcd.send_message(conn,b'\x04'); print(f'ATR={vpcd.receive_message(conn).hex().upper()}',flush=True)
   response=select(conn,ISD,'SELECT ISD setup')
   if not response.endswith(bytes.fromhex('9000')): raise RuntimeError('ISD setup failed')
   scp=vpcd.Scp03(conn); scp.authenticate()
   for path,label,aid in (
    (CAP/'nestedcontract/javacard/nestedcontract.cap','contract',None),
    (CAP/'first/javacard/first.cap','first',bytes.fromhex('A00000015700000201')),
    (CAP/'second/javacard/second.cap','second',bytes.fromhex('A00000015700000301')),
    (CAP/'client/javacard/client.cap','client',CLIENT),
   ):
    item=component(path); response=vpcd.load_package(scp,item[0],item[1])
    print(f'GP_LOAD package={label} response={response.hex().upper()}',flush=True)
    if response.hex().upper()!='9000': raise RuntimeError(f'load {label} failed')
    if aid is not None:
     response=vpcd.install_applet(scp,item[1],aid,aid)
     print(f'GP_INSTALL package={label} response={response.hex().upper()}',flush=True)
     if response.hex().upper()!='9000': raise RuntimeError(f'install {label} failed')
   expect('select-client',select(conn,CLIENT,'SELECT client'),'9000')
   expected={
    0x00:'22009000',0x01:'22019000',0x02:'22029000',0x03:'22039000',0x04:'22049000',
    0x05:'22059000',0x06:'22069000',0x09:'11099000',0x0A:'11109000',0x0B:'220B9000',
    0x0C:'220C9000',0x0D:'110D9000',0x20:'1120A55A9000'}
   for ins,wanted in expected.items():
    raw=bytes((0x80,ins,0,0,0)); stage=f'nested-INS-{ins:02X}'
    expect(stage,exchange(conn,raw,stage),wanted)
   expect('deselect-client',select(conn,ISD,'SELECT ISD deselect client'),'6F0A8408A0000001510000009000')
   expect('reselect-client',select(conn,CLIENT,'SELECT client after deselect'),'9000')
   expect('state-after-reselect',exchange(conn,bytes.fromhex('800B000000'),'state-after-reselect'),'220B9000')
   vpcd.send_message(conn,b'\x01'); vpcd.send_message(conn,b'\x04'); print(f'RESET_ATR={vpcd.receive_message(conn).hex().upper()}',flush=True)
   expect('select-after-reset',select(conn,CLIENT,'SELECT client after reset'),'9000')
   expect('state-after-reset',exchange(conn,bytes.fromhex('800B000000'),'state-after-reset'),'220B9000')
   expect('normal-after-reset',exchange(conn,bytes.fromhex('8000000000'),'normal-after-reset'),'22009000')
   expect('health',select(conn,ISD,'SELECT ISD final health'),'6F0A8408A0000001510000009000')
 except Exception as exc:
  failures.append(f'exception:{type(exc).__name__}'); print(f'RUN_ERROR {type(exc).__name__}:{exc}',flush=True)
 finally:
  if process.poll() is None: process.terminate()
  try: process.wait(timeout=10)
  except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
  print(f'EMULATOR exit={process.returncode}',flush=True)
print(f'NESTED:RAW_COMPLETE failures={len(failures)} detail={failures}',flush=True)
sys.exit(1 if failures else 0)
