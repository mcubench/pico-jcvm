package libapp;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import libpin.LibPolicyPIN;

// DR-20261222-L1 / R042-1-1 regression applet. INS 01 runs one scenario on a
// library PIN used directly and on an applet subclass of it; the two results
// must be identical. INS 02 checks an applet override below a library class
// without overrides. INS 03 checks exceptions thrown by library overrides.
public final class LibPinApplet extends Applet {
  private static final byte[] GOOD = {1, 2, 3, 4};
  private static final byte[] BAD = {1, 2, 3, 5};

  public static void install(byte[] array, short offset, byte length) {
    new LibPinApplet().register();
  }

  private static byte flag(boolean value) {
    return value ? (byte)1 : (byte)0;
  }

  private static void scenario(LibPolicyPIN pin, byte[] out, short at) {
    pin.update(GOOD, (short)0, (byte)4);
    out[at] = flag(pin.check(BAD, (short)0, (byte)4));
    out[(short)(at + 1)] = flag(pin.check(GOOD, (short)0, (byte)4));
    out[(short)(at + 2)] = flag(pin.isValidated());
    pin.setArmed(true);
    out[(short)(at + 3)] = flag(pin.isValidated());
    pin.reset();
    out[(short)(at + 4)] = flag(pin.isValidated());
    out[(short)(at + 5)] = pin.getCount();
    out[(short)(at + 6)] = pin.setCount();
    out[(short)(at + 7)] = pin.getTriesRemaining();
  }

  private static void throwing(LibPolicyPIN pin, byte[] out, short at) {
    pin.update(GOOD, (short)0, (byte)4);
    pin.setThrowMode((byte)2);
    out[at] = 0;
    try {
      pin.check(GOOD, (short)0, (byte)4);
    } catch (ISOException e) {
      out[at] = (byte)e.getReason();
    }
    out[(short)(at + 1)] = pin.getTriesRemaining();
    pin.setThrowMode((byte)1);
    out[(short)(at + 2)] = 0;
    try {
      pin.isValidated();
    } catch (ISOException e) {
      out[(short)(at + 2)] = (byte)e.getReason();
    }
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    switch (buffer[ISO7816.OFFSET_INS]) {
      case 1:
        scenario(new LibPolicyPIN(), buffer, (short)0);
        scenario(new AppPIN(), buffer, (short)8);
        apdu.setOutgoingAndSend((short)0, (short)16);
        return;
      case 2: {
        AppOverridePIN pin = new AppOverridePIN();
        pin.update(GOOD, (short)0, (byte)4);
        buffer[0] = flag(pin.check(GOOD, (short)0, (byte)4));
        buffer[1] = flag(pin.isValidated());
        buffer[2] = pin.gets;
        buffer[3] = pin.sets;
        buffer[4] = flag(pin.mine);
        apdu.setOutgoingAndSend((short)0, (short)5);
        return;
      }
      case 3:
        throwing(new LibPolicyPIN(), buffer, (short)0);
        throwing(new AppPIN(), buffer, (short)3);
        apdu.setOutgoingAndSend((short)0, (short)6);
        return;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }
}
