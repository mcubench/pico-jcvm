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
  private static final byte[] OUTER_SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  private static final byte[] SECOND_SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x02
  };
  private Object[] retainedTransientSlots;
  private Object[] retainedPersistentSlots;

  private ServiceApplet() {
    retainedTransientSlots = JCSystem.makeTransientObjectArray(
        (short) 2, JCSystem.CLEAR_ON_RESET);
    retainedPersistentSlots = new Object[2];
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ServiceApplet();
  }

  public void process(APDU apdu) {
  }

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    if (parameter != 0x5A || clientAID == null ||
        (!clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length) &&
         !clientAID.equals(OUTER_SERVICE_AID, (short) 0,
                           (byte) OUTER_SERVICE_AID.length))) {
      return null;
    }
    return this;
  }

  public short retainTransactionObjects(Object persistent, Object transientValue,
                                        Object[] global) {
    short result = 0;
    if (retainedTransientSlots != null) result |= 0x1000;
    if (retainedPersistentSlots != null) result |= 0x2000;
    try {
      retainedTransientSlots[0] = persistent;
      if (retainedTransientSlots[0] == persistent) result |= 1;
    } catch (SecurityException denied) {
      result |= 0x40;
    }
    try {
      retainedTransientSlots[1] = transientValue;
      if (retainedTransientSlots[1] == transientValue) result |= 2;
    } catch (SecurityException denied) {
      result |= 0x80;
    }
    try {
      retainedPersistentSlots[0] = persistent;
      if (retainedPersistentSlots[0] == persistent) result |= 4;
    } catch (SecurityException denied) {
      result |= 0x100;
    }
    try {
      retainedPersistentSlots[1] = transientValue;
      if (retainedPersistentSlots[1] == transientValue) result |= 8;
    } catch (SecurityException denied) {
      result |= 0x200;
    }
    try {
      global[0] = persistent;
      if (global[0] == persistent) result |= 0x10;
    } catch (SecurityException denied) {
      result |= 0x400;
    }
    try {
      global[1] = transientValue;
      if (global[1] == transientValue) result |= 0x20;
    } catch (SecurityException denied) {
      result |= 0x800;
    }
    return result;
  }

  public short inspectRetainedTransactionObjects() {
    short result = 0;
    if (retainedTransientSlots == null) result |= 1;
    if (retainedTransientSlots != null && retainedTransientSlots[0] != null) result |= 2;
    if (retainedTransientSlots != null && retainedTransientSlots[1] != null) result |= 4;
    if (retainedPersistentSlots == null) result |= 8;
    if (retainedPersistentSlots != null && retainedPersistentSlots[0] != null) result |= 0x10;
    if (retainedPersistentSlots != null && retainedPersistentSlots[1] != null) result |= 0x20;
    return result;
  }

  public Object getRetainedTransactionObject(byte which) {
    if (which == 0 || which == 1) {
      return retainedTransientSlots == null ? null : retainedTransientSlots[which];
    }
    if (which == 2 || which == 3) {
      return retainedPersistentSlots == null ? null : retainedPersistentSlots[which - 2];
    }
    return null;
  }

  public Object echoTransactionObject(Object value) {
    return value;
  }

  public Object getGlobalTransactionObject(Object[] global, byte which) {
    return global[which];
  }

  public short inspectGlobalValues(Object[] global) {
    if (global == null) return 1;
    short result = 0;
    for (byte index = 0; index < 2; index++) {
      short success = index == 0 ? (short) 2 : (short) 0x10;
      short denied = index == 0 ? (short) 4 : (short) 0x20;
      short wrong = index == 0 ? (short) 8 : (short) 0x40;
      try {
        byte[] value = (byte[]) global[index];
        if (value != null && value.length >= 0) result |= success;
        else result |= wrong;
      } catch (SecurityException expected) {
        result |= denied;
      } catch (RuntimeException other) {
        result |= wrong;
      }
    }
    return result;
  }

  public void storeCreatedObject() {
    retainedTransientSlots[0] = new Object();
  }

  public boolean createdObjectIsNull() {
    return retainedTransientSlots[0] == null;
  }

  public short throwIso(short reason) {
    javacard.framework.ISOException.throwIt(reason);
    return 0;
  }

  private Probe secondService() {
    AID aid = JCSystem.lookupAID(SECOND_SERVICE_AID, (short) 0,
                                 (byte) SECOND_SERVICE_AID.length);
    return (Probe) JCSystem.getAppletShareableInterfaceObject(aid, (byte) 0x5A);
  }

  public short nestedStoreCreatedObject() {
    try {
      Probe nested = secondService();
      if (nested == null) return 0x40;
      nested.storeCreatedObject();
      return nested.createdObjectIsNull() ? (short) 0x50 : (short) 1;
    } catch (SecurityException denied) {
      return 0x60;
    } catch (RuntimeException wrong) {
      return 0x70;
    }
  }

  public boolean nestedCreatedObjectIsNull() {
    try {
      Probe nested = secondService();
      return nested == null || nested.createdObjectIsNull();
    } catch (RuntimeException denied) {
      return true;
    }
  }

  public short inspectGraph(Object[] graph) {
    if (graph == null) return 0;
    try {
      if (graph.length == 2 && graph[0] instanceof byte[] &&
          graph[1] instanceof byte[]) return 1;
      return 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  public short raiseVmArrayIndex() {
    // This is an applet-fresh object, not a JCRE cached VM exception. Its SIO
    // copy therefore exercises the non-JCRE addInstance path.
    throw new ArrayIndexOutOfBoundsException();
  }
}
