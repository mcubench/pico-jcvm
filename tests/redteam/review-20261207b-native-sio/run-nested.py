#!/usr/bin/env python3
import os,socket,subprocess,sys
from hashlib import sha256
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]; BASE=ROOT/'build/review-20261207b-native-sio'
sys.path.insert(0,str(ROOT/'tests/integration'))
import pc_vpcd_multipackage_test as vpcd
import sio_cross_aid_vpcd_test as sio
RUN_TAG=os.environ.get('NESTED_RUN_TAG','emulator')
EMULATOR=Path(os.environ.get('CHOUPI_EMULATOR',BASE/'pc-current-sanitized/choupi'))
ROM=Path(os.environ.get('CHOUPI_ROM',BASE/'pc-current-sanitized/flash'))
CAP=BASE/'nested-cap'; memory=BASE/f'nested-{RUN_TAG}-runtime.bin'
memory.write_bytes(b''); Path(f'{memory}.cap-registry').unlink(missing_ok=True)
log=ROOT/f'artifacts/logs/review-20261207b-native-sio-nested-{RUN_TAG}-emulator.log'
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
print(f'HOST emulator_sha256={sha256(EMULATOR.read_bytes()).hexdigest()} rom_sha256={sha256(ROM.read_bytes()).hexdigest()} apdu_timeout_s=20 max_stages=180',flush=True)
failures=[]
def expect(stage,response,wanted):
 ok=response.hex().upper()==wanted
 print(f'EXPECT stage={stage} actual={response.hex().upper()} expected={wanted} result={"PASS" if ok else "FAIL"}',flush=True)
 if not ok: failures.append(stage)
def command(ins,wanted,stage,p1=0):
 expect(stage,exchange(conn,bytes((0x80,ins,p1,0,0)),stage),wanted)
def deselect_reselect(stage):
 expect(f'{stage}-deselect',select(conn,ISD,f'SELECT ISD {stage}'),'6F0A8408A0000001510000009000')
 expect(f'{stage}-reselect',select(conn,CLIENT,f'SELECT client {stage}'),'9000')
def restart_process(stage):
 global conn,process
 process,conn=sio.restart_vpcd_after_disconnect(conn,process,listener,command_line,env,log,stage)
 expect(f'{stage}-select-after-restart',select(conn,CLIENT,f'SELECT client {stage}'),'9000')
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
 listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('127.0.0.1',0)); listener.listen(1); host,port=listener.getsockname()
 dummy=ROOT/'build/tests/jcalgtest/algtest-v184-load-code.bin'
 command_line=[str(ROOT/'tools/env'),str(EMULATOR),'-m',str(memory),'-s','--vpcd',f'{host}:{port}',
   '--applet-aid',vpcd.EMPTY_CARD_AID.hex(),'--package-id','63','--cap-code',str(dummy),'--rom-mask',str(ROM)]
 env=os.environ.copy(); env['ASAN_OPTIONS']='detect_leaks=0:halt_on_error=1:abort_on_error=1'; env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
 with log.open('wb') as out: process=subprocess.Popen(command_line,cwd=ROOT,stdout=out,stderr=out,env=env)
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
    0x05:'22059000',0x06:'22069000',0x07:'22079000',0x08:'11089000',
    0x09:'11099000',0x0A:'11109000',0x0B:'220B9000',0x0C:'220C9000',
    0x0D:'110D9000',0x0E:'11149000',0x11:'11119000',0x12:'11129000',
    0x20:'1120A55A9000',
    0x42:'57019000',0x43:'57119000',0x44:'57209000',0x45:'57319000'}
   for ins,wanted in expected.items():
    command(ins,wanted,f'nested-INS-{ins:02X}')
    if ins in (0x42,0x44,0x45):
     command(0x47,'57479000',f'nested-INS-{ins:02X}-gc-replacements')
     command(0x41,'55019000',f'nested-INS-{ins:02X}-client-root-after-gc')
   for label,abort_ins,commit_ins,root,kind in (
    ('transient',0x30,0x31,0,0),('persistent-field',0x32,0x33,1,0),
    ('persistent-array',0x34,0x35,2,0),('global',0x36,0x37,3,0),
    ('native-digest',0x38,0x39,0,1),('indirect-graph',0x3A,0x3B,0,2),
   ):
    for aborted,ins in ((True,abort_ins),(False,commit_ins)):
     stage=f'root-{label}-{"abort" if aborted else "commit"}'
     command(ins,'53019000' if aborted else '53109000',stage)
     exchange(conn,bytes.fromhex('8048000000'),f'{stage}-last-stage')
     command(0x47,'57479000',f'{stage}-gc-replacements')
     if root!=3: command(0x40,'54019000' if aborted else '54009000',f'{stage}-root-after-gc',root)
     command(0x41,'55019000',f'{stage}-client-root-after-gc')
     if kind==2: command(0x40,'54019000' if aborted else '54009000',f'{stage}-child-after-gc',4)
     deselect_reselect(stage)
     if root!=3: command(0x40,'54019000' if aborted else '54009000',f'{stage}-root-after-deselect',root)
     command(0x41,'55019000',f'{stage}-client-root-after-deselect')
     if kind==2: command(0x40,'54019000' if aborted else '54009000',f'{stage}-child-after-deselect',4)
     restart_process(stage)
     held_after_restart=not aborted and root in (1,2)
     if root!=3: command(0x40,'54009000' if held_after_restart else '54019000',f'{stage}-root-after-restart',root)
     command(0x41,'55019000',f'{stage}-client-root-after-restart')
     if kind==2: command(0x40,'54019000',f'{stage}-child-after-restart',4)
     if not aborted and root in (1,2):
      sole=f'{stage}-sole-server-root'
      command(0x4A,'544A9000',f'{sole}-drop-client-root')
      command(0x47,'57479000',f'{sole}-gc-replacements')
      command(0x40,'54009000',f'{sole}-root-after-gc',root)
      if kind==2: command(0x40,'54009000',f'{sole}-child-after-gc',4)
      command(0x41,'55009000',f'{sole}-client-root-cleared')
      deselect_reselect(sole)
      command(0x40,'54009000',f'{sole}-root-after-deselect',root)
      if kind==2: command(0x40,'54009000',f'{sole}-child-after-deselect',4)
      restart_process(sole)
      command(0x40,'54009000' if root in (1,2) else '54019000',f'{sole}-root-after-restart',root)
      if kind==2: command(0x40,'54019000',f'{sole}-child-after-restart',4)
    command(0x3F,'543F9000',f'root-{label}-clear')
   for aborted,ins in ((True,0x3C),(False,0x3D)):
    stage=f'caught-copy-{"abort" if aborted else "commit"}'
    command(ins,'56019000' if aborted else '56109000',stage)
    command(0x47,'57479000',f'{stage}-gc-replacements')
    command(0x46,'54019000' if aborted else '54009000',f'{stage}-after-gc')
    deselect_reselect(stage)
    command(0x46,'54019000' if aborted else '54009000',f'{stage}-after-deselect')
    restart_process(stage)
    command(0x46,'54019000',f'{stage}-after-restart')
   command(0x3F,'543F9000','clear-caught-copy')
   deselect_reselect('final-deselect')
   command(0x0B,'220B9000','state-after-reselect')
   vpcd.send_message(conn,b'\x01'); vpcd.send_message(conn,b'\x04'); print(f'RESET_ATR={vpcd.receive_message(conn).hex().upper()}',flush=True)
   expect('select-after-reset',select(conn,CLIENT,'SELECT client after reset'),'9000')
   command(0x0B,'220B9000','state-after-reset')
   command(0x00,'22009000','normal-after-reset')
   restart_process('cold-cached-iso-setup')
   command(0x43,'57119000','cold-cached-iso-abort')
   command(0x00,'22009000','normal-immediately-after-cold-cached-iso-abort')
   command(0x47,'57479000','cold-cached-iso-abort-gc-replacements')
   command(0x41,'55019000','cold-cached-iso-client-root-after-gc')
   command(0x00,'22009000','normal-after-cold-cached-iso-abort')
   expect('health',select(conn,ISD,'SELECT ISD final health'),'6F0A8408A0000001510000009000')
 except Exception as exc:
  failures.append(f'exception:{type(exc).__name__}'); print(f'RUN_ERROR {type(exc).__name__}:{exc}',flush=True)
 finally:
  try: conn.close()
  except Exception: pass
  if process.poll() is None: process.terminate()
  try: process.wait(timeout=10)
  except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
  print(f'EMULATOR exit={process.returncode}',flush=True)
print(f'NESTED:RAW_COMPLETE failures={len(failures)} detail={failures}',flush=True)
sys.exit(1 if failures else 0)
