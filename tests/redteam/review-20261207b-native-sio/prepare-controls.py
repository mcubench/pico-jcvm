from pathlib import Path
import re

base = (Path(__file__).resolve().parents[3] / 'build/review-20261207b-native-sio')
service = base / 'h05/jca/service.jca'
text = service.read_text()
pattern = re.compile(r'(\.method public referenceResult\(\)\[B 9 \{).*?(^\s*\})', re.M | re.S)
body = '\n\t\t\t.stack 1;\n\t\t\t.locals 0;\n\n\t\t\t\tL0:\tgetfield_a_this 0;\n\t\t\t\t\tareturn;\n'
updated, count = pattern.subn(lambda m: m.group(1) + body + m.group(2), text)
if count != 1:
    raise SystemExit(f'H05 normal referenceResult matches={count}')
service.write_text(updated)
print('H05_REPAIR normal referenceResult=service_owned_private_byte_array; hostile CAPs unchanged')

java = base / 'InvokeSpecialApplet.java'
text = java.read_text()
text = text.replace('import javacard.framework.ISO7816;',
                    'import javacard.framework.ISO7816;\nimport javacard.framework.Util;')
text = text.replace('    /** The build removes this checkcast. */',
'''    private short nativeFill(byte[] target) {
      return Util.arrayFillNonAtomic(target, (short) 0, (short) 1, (byte) 0x77);
    }

    static short probeNative(Object receiver, byte[] target) {
      return asA(receiver).nativeFill(target);
    }

    /** The build removes this checkcast. */''')
text = text.replace('    private short other = 0x2222;',
                    '    private short other = 0x2222;\n    private byte[] owned = new byte[1];')
text = text.replace('      } else if (ins == (byte) 0x42) {',
'''      } else if (ins == (byte) 0x40 + 3) {
        B receiver = new B();
        value = A.probeNative(receiver, receiver.owned);
        if (receiver.owned[0] != 0x77) value = (short) 0x3333;
      } else if (ins == (byte) 0x44) {
        A receiver = new A();
        value = A.probeNative(receiver, new byte[1]);
      } else if (ins == (byte) 0x42) {''')
java.write_text(text)
print('H02_REPAIR added wrong-object native fill and legitimate native control; owner-field controls retained')
