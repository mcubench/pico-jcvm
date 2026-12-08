package sio.service;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import sio.contract.Probe;

public final class ServiceApplet extends Applet implements Probe {
  private static final byte[] CLIENT_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x01
  };
  private Object[] retainedSlots;

  private ServiceApplet() {
    retainedSlots = JCSystem.makeTransientObjectArray(
        (short) 2, JCSystem.CLEAR_ON_RESET);
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ServiceApplet();
  }

  public void process(APDU apdu) {
  }

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    if (parameter != 0x5A || clientAID == null ||
        !clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      return null;
    }
    return this;
  }

  public short retainTransactionObjects(Object persistent, Object transientValue) {
    short result = 0;
    try {
      retainedSlots[0] = persistent;
      if (retainedSlots[0] == persistent) result |= 1;
    } catch (SecurityException denied) {
      result |= 0x40;
    }
    try {
      retainedSlots[1] = transientValue;
      if (retainedSlots[1] == transientValue) result |= 2;
    } catch (SecurityException denied) {
      result |= 0x80;
    }
    if (retainedSlots != null) result |= 4;
    return result;
  }

  public short inspectRetainedTransactionObjects() {
    short result = 0;
    if (retainedSlots == null) result |= 1;
    if (retainedSlots != null && retainedSlots[0] != null) result |= 2;
    if (retainedSlots != null && retainedSlots[1] != null) result |= 4;
    return result;
  }

  public Object getRetainedTransactionObject(byte which) {
    if (retainedSlots == null || which < 0 || which > 1) return null;
    return retainedSlots[which];
  }

  public short raiseVmArrayIndex() {
    byte[] value = new byte[1];
    value[(short) (value.length + 1)] = 0;
    return 0;
  }
}
