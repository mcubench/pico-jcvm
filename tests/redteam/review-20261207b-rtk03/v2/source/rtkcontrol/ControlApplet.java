package rtkcontrol;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.Util;
import rtklib.ArrayFactory;

public final class ControlApplet extends Applet {
  private Object held;

  private ControlApplet() { register(); }
  public static void install(byte[] buffer, short offset, byte length) { new ControlApplet(); }

  private void send(APDU apdu, byte[] buffer, short a, short b, short c, short d, short e) {
    Util.setShort(buffer, (short) 0, a);
    Util.setShort(buffer, (short) 2, b);
    Util.setShort(buffer, (short) 4, c);
    Util.setShort(buffer, (short) 6, d);
    Util.setShort(buffer, (short) 8, e);
    apdu.setOutgoingAndSend((short) 0, (short) 10);
  }

  private void sendOne(APDU apdu, byte[] buffer, short value) {
    Util.setShort(buffer, (short) 0, value);
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }

  public void process(APDU apdu) {
    byte[] buffer = apdu.getBuffer();
    if (buffer[0] == 0 && buffer[1] == (byte) 0xA4) return;
    try {
      if (buffer[1] == 0x30) {
        held = ArrayFactory.create();
        short initialized = ArrayFactory.retainedState();
        short privateValue = ArrayFactory.readRetained();
        short sameType = ArrayFactory.sameTypeControl();
        short restored = ArrayFactory.retainedState();
        send(apdu, buffer, initialized, privateValue, sameType, restored,
             held == ArrayFactory.create() ? (short) 1 : (short) 0);
      } else if (buffer[1] == 0x31) {
        send(apdu, buffer,
             held == ArrayFactory.create() ? (short) 1 : (short) 0,
             ArrayFactory.retainedState(), ArrayFactory.arrayLength(),
             ArrayFactory.arrayTransient(), ArrayFactory.elementTransient());
      } else if (buffer[1] == 0x32) {
        sendOne(apdu, buffer, ArrayFactory.readRetained());
      } else if (buffer[1] == 0x33) {
        short count = apdu.setIncomingAndReceive();
        if (count != 2) ISOException.throwIt((short) 0x6700);
        short value = Util.getShort(buffer, (short) 5);
        ArrayFactory.writeRetained(value);
        sendOne(apdu, buffer, ArrayFactory.readRetained());
      } else if (buffer[1] == 0x34) {
        sendOne(apdu, buffer, ArrayFactory.legitimateNegative());
      } else {
        ISOException.throwIt((short) 0x6D00);
      }
    } catch (ClassCastException rejected) {
      ISOException.throwIt((short) 0x4C30);
    } catch (ArrayStoreException rejected) {
      ISOException.throwIt((short) 0xA530);
    } catch (SecurityException rejected) {
      ISOException.throwIt((short) 0x5E30);
    }
  }
}
