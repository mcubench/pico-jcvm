import hashlib, sys
from cryptography.hazmat.primitives.asymmetric import rsa
def i2b(x, n=128): return x.to_bytes(n, 'big')
def icbrt(n):
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        m = (lo + hi) // 2
        if m ** 3 < n: lo = m + 1
        else: hi = m
    return lo
lfdbh = hashlib.sha256(b'probe').digest()
SHA1_DI = bytes.fromhex('3021300906052b0e03021a05000414')
SHA1_DI_NONULL = bytes.fromhex('301f300706052b0e03021a0414')
SHA256_DI = bytes.fromhex('3031300d060960864801650304020105000420')
MD5_DI = bytes.fromhex('3020300c06082a864886f70d020505000410')
h1 = hashlib.sha1(lfdbh).digest()
def em(body, bt=1, ff=None):
    pad = 128 - 3 - len(body)
    if ff is None: ff = pad
    ps = (b'\xff' if bt == 1 else b'\x01') * ff
    m = b'\x00' + bytes([bt]) + ps + b'\x00' + body
    return m.rjust(128, b'\x00') if len(m) < 128 else m[:128]
lines = []
for e in (3, 65537):
    k = rsa.generate_private_key(public_exponent=e, key_size=1024)
    pn = k.private_numbers(); n = pn.public_numbers.n; d = pn.d
    nh = '%0256x' % n; eh = ('%x' % e); eh = ('0' * (len(eh) % 2)) + eh
    def sign(m): return i2b(pow(int.from_bytes(m, 'big'), d, n))
    V = {
      'valid': em(SHA1_DI + h1),
      'di_no_null_params': em(SHA1_DI_NONULL + h1),
      'sha256_di_same_msg': em(SHA256_DI + hashlib.sha256(lfdbh).digest()),
      'md5_di': em(MD5_DI + hashlib.md5(lfdbh).digest()),
      'raw_hash_no_di': em(h1),
      'hash_of_hash_wrong': em(SHA1_DI + hashlib.sha1(h1).digest()),
      'trailing_garbage': em(SHA1_DI + h1 + b'\x00'*4)[:-4][:0] or None,
      'bt02': em(SHA1_DI + h1, bt=2),
      'long_form_len_di': em(bytes.fromhex('308121300906052b0e03021a05000414') + h1),
      'oid_param_garbage': em(bytes.fromhex('3023300b06052b0e03021a0502000004') + b'\x14' + h1),
    }
    # garbage after digest: shorter PS, digest not right-aligned
    body = SHA1_DI + h1
    m = b'\x00\x01' + b'\xff'*8 + b'\x00' + body
    V['garbage_after_digest'] = m + b'\x5a' * (128 - len(m))
    # Missing separator 00 replaced by ff
    V['no_separator'] = b'\x00\x01' + b'\xff'*(128-2-len(body)) + body
    # PS less than 8 bytes: leading zeros in place of 0001
    V['short_ps'] = (b'\x00'*(128-3-7-len(body)) + b'\x00\x01' + b'\xff'*7 + b'\x00' + body)
    out = {}
    for name, m in V.items():
        if m is None: continue
        assert len(m) == 128, (name, len(m))
        out[name] = sign(m)
    if e == 3:
        # Bleichenbacher'06 style forgery without the private key
        target = b'\x00\x01\xff\xff\xff\x00' + body
        t = int.from_bytes(target + b'\xff' * (128 - len(target)), 'big')
        s = icbrt(t)
        out['bleichenbacher_e3_forgery'] = i2b(s)
        out['sig_eq_modulus'] = i2b(n)
        out['sig_n_plus_valid'] = None
    out['sig_zero'] = bytes(128); out['sig_one'] = i2b(1); out['sig_n_minus_1'] = i2b(n - 1)
    for name, s in out.items():
        if s is None: continue
        lines.append(f'e{e}_{name} {nh} {eh} {lfdbh.hex()} {s.hex()}')
    # valid sig but presented with 20-byte truncated LFDBH, and with SHA-1(code) LFDBH
    lines.append(f'e{e}_valid_wrong_lfdbh_len {nh} {eh} {lfdbh[:20].hex()} {out["valid"].hex()}')
print('\n'.join(lines))
