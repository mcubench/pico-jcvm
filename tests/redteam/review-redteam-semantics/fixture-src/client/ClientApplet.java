package sio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import sio.contract.Probe;

public final class ClientApplet extends Applet {
  private static final byte[] SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  private RuntimeException retainedException;
  private static RuntimeException retainedStaticException;

  private ClientApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ClientApplet();
  }

  private Probe getProbe() {
    AID server = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                    (byte) SERVICE_AID.length);
    return (Probe) JCSystem.getAppletShareableInterfaceObject(server, (byte) 0x5A);
  }

  // 0 null; 1 usable expected byte[]; 2 wrong data/type; 3/4 caught failures.
  private byte readArray(Object value) {
    if (value == null) return 0;
    try {
      byte[] array = (byte[]) value;
      return array.length == 1 && array[0] == (byte) 0x5A ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  // 0 null; 1 concrete fresh AIOOBE and Object.equals are usable; 2-4 failures.
  private byte useException(Object value) {
    if (value == null) return 0;
    try {
      ArrayIndexOutOfBoundsException copy = (ArrayIndexOutOfBoundsException) value;
      return copy.equals(copy) ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private void rtk02(APDU apdu, Probe probe, boolean commit) {
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
    JCSystem.beginTransaction();
    byte[] persistent = new byte[1];
    persistent[0] = (byte) 0x5A;
    byte[] transientValue = JCSystem.makeTransientByteArray(
        (short) 1, JCSystem.CLEAR_ON_RESET);
    transientValue[0] = (byte) 0x5A;
    global[0] = persistent;
    global[1] = transientValue;
    short serviceSetup = probe.retainTransactionObjects(persistent, transientValue);
    byte clientSetup = 0;
    if (persistent != null) clientSetup |= 1;
    if (transientValue != null) clientSetup |= 2;
    if (global != null) clientSetup |= 4;
    if (global[0] == persistent) clientSetup |= 8;
    if (global[1] == transientValue) clientSetup |= 16;
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();

    byte[] buffer = apdu.getBuffer();
    buffer[0] = (byte) serviceSetup;
    buffer[1] = clientSetup;
    buffer[2] = (byte) probe.inspectRetainedTransactionObjects();
    buffer[3] = (byte) ((persistent != null ? 1 : 0) |
                        (transientValue != null ? 2 : 0));
    buffer[4] = (byte) (global == null ? 1 : 0);
    buffer[5] = (byte) (global == null ? 0 :
        ((global[0] != null ? 1 : 0) | (global[1] != null ? 2 : 0)));
    buffer[6] = (byte) ((readArray(persistent) & 0x0F) |
                        (readArray(transientValue) << 4));
    buffer[7] = global == null ? 0 :
        (byte) ((readArray(global[0]) & 0x0F) | (readArray(global[1]) << 4));
    buffer[8] = readArray(probe.getRetainedTransactionObject((byte) 0));
    buffer[9] = readArray(probe.getRetainedTransactionObject((byte) 1));
    apdu.setOutgoingAndSend((short) 0, (short) 10);
  }

  private void rtk05(APDU apdu, Probe probe, boolean commit) {
    // Clear the positive control before starting, so abort cannot restore it.
    retainedException = null;
    retainedStaticException = null;
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
    RuntimeException copied = null;
    byte setup = 0;
    JCSystem.beginTransaction();
    try {
      probe.raiseVmArrayIndex();
    } catch (ArrayIndexOutOfBoundsException freshCopy) {
      copied = freshCopy;
      setup |= 1;
    } catch (SecurityException substituted) {
      setup = 0x41;
    } catch (javacard.framework.SystemException substituted) {
      setup = 0x42;
    } catch (IndexOutOfBoundsException wrongParent) {
      setup = 0x43;
    } catch (RuntimeException wrongException) {
      setup = 0x44;
    }
    if (copied != null) setup |= 16;
    try {
      retainedException = copied;
      if (copied != null && retainedException == copied) setup |= 2;
    } catch (SecurityException denied) {
      setup |= 32;
    }
    try {
      retainedStaticException = copied;
      if (copied != null && retainedStaticException == copied) setup |= 4;
    } catch (SecurityException denied) {
      setup |= 64;
    }
    try {
      global[0] = copied;
      if (copied != null && global[0] == copied) setup |= 8;
    } catch (SecurityException denied) {
      setup |= (byte) 0x80;
    }
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();

    byte roots = (byte) ((copied != null ? 1 : 0) |
                         (retainedException != null ? 2 : 0) |
                         (retainedStaticException != null ? 4 : 0) |
                         (global != null && global[0] != null ? 8 : 0) |
                         (global == null ? 16 : 0));
    byte[] buffer = apdu.getBuffer();
    buffer[0] = setup;
    buffer[1] = roots;
    buffer[2] = useException(copied);
    buffer[3] = useException(retainedException);
    buffer[4] = useException(retainedStaticException);
    buffer[5] = global == null ? 0 : useException(global[0]);
    apdu.setOutgoingAndSend((short) 0, (short) 6);
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    Probe probe = getProbe();
    if (buffer[1] == 0x20) {
      rtk02(apdu, probe, buffer[2] == 1);
    } else if (buffer[1] == 0x30) {
      rtk05(apdu, probe, buffer[2] == 1);
    } else {
      ISOException.throwIt((short) 0x6D00);
    }
  }
}
