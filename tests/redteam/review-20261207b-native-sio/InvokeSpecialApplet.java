package invspecial.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.Util;

/**
 * Security regression fixture for gap G8 (docs/security/check-inventory.md):
 * invokespecial of a private method of class A on a receiver of the
 * unrelated class B. tools/build-invokespecial-fixture removes the checkcast
 * in A.asA(), as a hostile CAP can. Requirement-document 7.1: invokespecial
 * only on the current class, its superclass or a constructor.
 *
 * INS 40: B as A, call get() (reads A.secret). INS 41: B as A, call id()
 * (no field access). INS 42: genuine A, call get() (control).
 * Response: outcome, value. 00 vv = call ran; 03 = SecurityException;
 * 02 = other RuntimeException.
 */
public final class InvokeSpecialApplet extends Applet {
  static final class A {
    private short secret = 0x5A5A;

    private short get() {
      return secret;
    }

    private short id() {
      return this == null ? (short)0x2222 : (short)0x1111;
    }

    private short nativeFill(byte[] target) {
      return Util.arrayFillNonAtomic(target, (short) 0, (short) 1, (byte) 0x77);
    }

    static short probeNative(Object receiver, byte[] target) {
      return asA(receiver).nativeFill(target);
    }

    /** The build removes this checkcast. */
    private static A asA(Object value) {
      return (A) value;
    }

    // Inside A, private calls compile to invokespecial on the given receiver.
    static short probeGet(Object receiver) {
      return asA(receiver).get();
    }

    static short probeId(Object receiver) {
      return asA(receiver).id();
    }
  }

  static final class B {
    private short other = 0x2222;
    private byte[] owned = new byte[1];
  }

  private InvokeSpecialApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new InvokeSpecialApplet();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte ins = buffer[ISO7816.OFFSET_INS];
    byte outcome = 0;
    short value = 0;
    try {
      if (ins == (byte) 0x40) {
        value = A.probeGet(new B());
      } else if (ins == (byte) 0x41) {
        value = A.probeId(new B());
      } else if (ins == (byte) 0x40 + 3) {
        B receiver = new B();
        value = A.probeNative(receiver, receiver.owned);
        if (receiver.owned[0] != 0x77) value = (short) 0x3333;
      } else if (ins == (byte) 0x44) {
        A receiver = new A();
        value = A.probeNative(receiver, new byte[1]);
      } else if (ins == (byte) 0x42) {
        value = A.probeGet(new A());
      } else {
        return;
      }
    } catch (SecurityException e) {
      outcome = 0x03;
    } catch (RuntimeException e) {
      outcome = 0x02;
    }
    buffer[0] = outcome;
    buffer[1] = (byte) (value >> 8);
    buffer[2] = (byte) value;
    apdu.setOutgoingAndSend((short) 0, (short) 3);
  }
}
