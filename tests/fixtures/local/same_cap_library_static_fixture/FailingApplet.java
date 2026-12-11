package libsib;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import sio.contract.Registry;

/**
 * REV6-A1 rolled-back install: install() stores its own array {EE, 01} in the
 * library static, then fails before register(). The card must roll the static
 * back; no applet instance remains.
 */
public final class FailingApplet extends Applet {
  public static void install(byte[] buffer, short offset, byte length) {
    byte[] value = new byte[2];
    value[0] = (byte) 0xEE;
    value[1] = 0x01;
    Registry.put(value);
    ISOException.throwIt((short) 0x6A80);
  }

  public void process(APDU apdu) {
    ISOException.throwIt((short) 0x6D00);
  }
}
