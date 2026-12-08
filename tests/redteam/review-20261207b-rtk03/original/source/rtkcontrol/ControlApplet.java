package rtkcontrol;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import rtklib.ArrayFactory;

/** Independent library-state observer; the original same-type control remains separate. */
public final class ControlApplet extends Applet {
  private ControlApplet() { register(); }
  public static void install(byte[] buffer, short offset, byte length) { new ControlApplet(); }

  public void process(APDU apdu) {
    byte[] buffer = apdu.getBuffer();
    if (buffer[0] == 0 && buffer[1] == (byte) 0xA4) return;
    short state;
    if (buffer[1] == 0x30) {
      if (ArrayFactory.create() == null) ISOException.throwIt((short) 0x6F01);
      state = ArrayFactory.retainedState();
    } else if (buffer[1] == 0x31) {
      state = ArrayFactory.retainedState();
    } else {
      ISOException.throwIt((short) 0x6D00);
      return;
    }
    buffer[0] = (byte) state;
    apdu.setOutgoingAndSend((short) 0, (short) 1);
  }
}
