package libsib;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import sio.contract.Registry;

/**
 * REV6-A1 sibling check: both applets of this package share one context, so
 * an array either stores in the library static sio.contract.Registry.slot is
 * readable and writable by the other. INS 0x10 stores a new array {P1, P2};
 * INS 0x20 returns the stored array's two bytes and writes P1 into byte 0;
 * INS 0x30 returns 00 for an empty static, else 01 and the two bytes;
 * INS 0x40 returns the non-transactional install-entry PIN retry count.
 * SecurityException on use answers 7101.
 */
public final class WriterApplet extends Applet {
  static OwnerPIN installMarker;
  static byte[] wrongPin;

  private WriterApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    installMarker = new OwnerPIN((byte) 5, (byte) 1);
    wrongPin = new byte[] {1};
    new WriterApplet();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    try {
      if (buffer[1] == 0x10) {
        byte[] value = new byte[2];
        value[0] = buffer[2];
        value[1] = buffer[3];
        Registry.put(value);
        buffer[0] = 1;
        apdu.setOutgoingAndSend((short) 0, (short) 1);
      } else if (buffer[1] == 0x20) {
        byte[] value = (byte[]) Registry.get();
        Util.arrayCopyNonAtomic(value, (short) 0, buffer, (short) 0, (short) 2);
        value[0] = buffer[2];
        apdu.setOutgoingAndSend((short) 0, (short) 2);
      } else if (buffer[1] == 0x30) {
        byte[] value = (byte[]) Registry.get();
        if (value == null) {
          buffer[0] = 0;
          apdu.setOutgoingAndSend((short) 0, (short) 1);
        } else {
          buffer[0] = 1;
          Util.arrayCopyNonAtomic(value, (short) 0, buffer, (short) 1, (short) 2);
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        }
      } else if (buffer[1] == 0x40) {
        buffer[0] = (byte) installMarker.getTriesRemaining();
        apdu.setOutgoingAndSend((short) 0, (short) 1);
      } else {
        ISOException.throwIt((short) 0x6D00);
      }
    } catch (SecurityException exception) {
      ISOException.throwIt((short) 0x7101);
    }
  }
}
