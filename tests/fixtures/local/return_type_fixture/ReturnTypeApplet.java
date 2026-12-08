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
    if (typed() == 5) ISOException.throwIt((short) 0x6A01);
  }
}
