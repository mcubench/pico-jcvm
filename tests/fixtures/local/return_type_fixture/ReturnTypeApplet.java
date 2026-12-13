package returntype.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Security regression fixture for review item B2 (BCV-18). The control
 * returns short 5 from typed() and true from select(). tools/build-return-type-fixture
 * can rewrite either body to return a reference (RETURN_TYPE_PATCH=short or
 * select). The VM must not accept a return opcode that disagrees with the
 * declared type, and select() must yield a short/boolean result.
 */
public final class ReturnTypeApplet extends Applet {
  private ReturnTypeApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ReturnTypeApplet();
  }

  private static short typed() {
    return 5;
  }

  // Sixteen locals force an extended (4-byte) method_info header.
  private static short typedBig() {
    short a0 = 1, a1 = 1, a2 = 1, a3 = 1, a4 = 1, a5 = 1, a6 = 1, a7 = 1;
    short a8 = 1, a9 = 1, a10 = 1, a11 = 1, a12 = 1, a13 = 1, a14 = 1, a15 = 1;
    return (short) (a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 +
                    a12 + a13 + a14 + a15 - 11);
  }

  private static byte[] referenceResult() {
    return null;
  }

  public boolean select() {
    return true;
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    if (apdu.getBuffer()[ISO7816.OFFSET_INS] == 0x02) {
      referenceResult();
      ISOException.throwIt((short) 0x6A02);
    }
    if (apdu.getBuffer()[ISO7816.OFFSET_INS] == 0x03) {
      if (typedBig() == 5) ISOException.throwIt((short) 0x6A03);
      return;
    }
    if (apdu.getBuffer()[ISO7816.OFFSET_INS] == 0x04) {
      // The result is discarded, so only the declared-type check can notice.
      typedBig();
      ISOException.throwIt((short) 0x6A04);
    }
    if (typed() == 5) ISOException.throwIt((short) 0x6A01);
  }
}
