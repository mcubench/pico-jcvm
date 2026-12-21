import sys, os, hashlib, subprocess
out = sys.argv[1]
def L(n):
    if n < 128: return bytes([n])
    if n < 256: return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])
def tlv(t, v): return bytes([t]) + L(len(v)) + v
sig = bytes(range(128))
e2 = lambda aid: tlv(0xe2, tlv(0x4f, aid) + tlv(0xc3, sig))
code = bytes(300)
seeds = {
 'load0': b'\x00' + tlv(0xc4, code),
 'load1': b'\x00' + e2(b'\x05'*6) + tlv(0xc4, code),
 'load4': b'\x00' + e2(b'\x05'*6) + e2(b'\x06'*6) + e2(b'\x07'*16) + e2(b'\x08'*5) + tlv(0xc4, b'abc'),
}
mod = bytes.fromhex(subprocess.check_output(['openssl','rsa','-in',sys.argv[2],'-noout','-modulus']).decode().split('=')[1].strip())
seeds['putkey'] = b'\x01' + b'\x73' + tlv(0xa1, mod) + tlv(0xa0, b'\x01\x00\x01') + b'\x00'
rec = bytearray(1+1+16+3+1+49+1+1+1+1+128+1+4)
rec[0]=1; rec[1]=6; rec[2:8]=b'\x05'*6; rec[18:21]=b'\xc1\x00\x00'; rec[21]=0x0f
off=22+49+1; rec[off]=1; rec[off+1]=0x73; rec[off+2]=128; rec[off+3:off+3+128]=mod; rec[off+3+128]=3; rec[off+4+128:off+7+128]=b'\x01\x00\x01'
seeds['rec'] = b'\x02' + bytes(rec)
rec2 = bytearray(rec); rec2[off:] = bytes(len(rec2)-off)
seeds['rec2'] = b'\x02' + bytes(rec2)
pk = bytes([0xa0,0,0,1,0x51,0x53,0x50]); ap = pk + b'\x41'
seeds['ssd'] = b'\x03' + bytes([7]) + pk + bytes([8]) + ap + bytes([6]) + b'\x05'*6 + b'\x03\xc1\x00\x00' + b'\x00' + b'\x00'
seeds['ber'] = b'\x04\x82\x01\x00'
for k, v in seeds.items():
    open(os.path.join(out, k), 'wb').write(v)
print(len(seeds), 'seeds; rec len', len(rec))
