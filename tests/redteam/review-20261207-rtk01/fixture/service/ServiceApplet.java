package sio.service;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ServiceApplet extends Applet implements Probe {
  private static final byte[] CLIENT_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x01
  };
  private Object[] collisionArrays;

  private ServiceApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ServiceApplet();
  }

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    if (parameter != 0x5A || clientAID == null ||
        !clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      return null;
    }
    return this;
  }

  private static byte failure(RuntimeException error) {
    if (error instanceof SecurityException) return 0x01;
    if (error instanceof NullPointerException) return 0x02;
    if (error instanceof ClassCastException) return 0x03;
    if (error instanceof ArrayIndexOutOfBoundsException) return 0x05;
    if (error instanceof ArrayStoreException) return 0x06;
    return 0x04;
  }

  public void readGlobal(Object[] shared, byte[] out) {
    out[0] = (byte) 0xA5;
    Object value = null;
    try {
      value = Registry.globalGet(shared);
      if (value == null) {
        out[1] = 0x02;
        return;
      }
      out[1] = (byte) 0xA0;
    } catch (RuntimeException error) {
      out[1] = failure(error);
      return;
    }
    byte[] typed = null;
    try {
      typed = (byte[]) value;
      out[2] = (byte) 0xA0;
    } catch (RuntimeException error) {
      out[2] = failure(error);
      return;
    }
    try {
      out[6] = (byte) typed.length;
      out[3] = (byte) 0xA0;
    } catch (RuntimeException error) {
      out[3] = failure(error);
      return;
    }
    try {
      out[4] = typed[0];
      out[5] = (byte) 0xA0;
    } catch (RuntimeException error) {
      out[5] = failure(error);
    }
  }

  public void collisionGlobal(Object[] shared, byte[] out) {
    out[0] = (byte) 0xA5;
    out[9] = (byte) 0xFF;
    out[12] = (byte) 0xFF;
    out[13] = (byte) 0xFF;
    if (collisionArrays == null) {
      Object[] holder = new Object[48];
      for (short index = 0; index < (short) holder.length; index++) {
        holder[index] = new byte[] {(byte) (0x20 + index)};
      }
      collisionArrays = holder;
    }
    byte baseline = 0;
    for (short index = 0; index < (short) collisionArrays.length; index++) {
      byte[] victim = (byte[]) collisionArrays[index];
      if (victim != null && victim.length == 1 &&
          victim[0] == (byte) (0x20 + index)) {
        baseline++;
      }
    }
    out[7] = baseline;
    readGlobal(shared, out);
    if (out[1] != (byte) 0xA0 || out[2] != (byte) 0xA0 ||
        out[3] != (byte) 0xA0 || out[5] != (byte) 0xA0) {
      return;
    }
    Object transferred = Registry.globalGet(shared);
    byte identityMatches = 0;
    short identityIndex = -1;
    try {
      for (short index = 0; index < (short) collisionArrays.length; index++) {
        if (collisionArrays[index] == transferred) {
          identityMatches++;
          identityIndex = index;
        }
      }
    } catch (RuntimeException error) {
      out[8] = (byte) 0xE0;
      out[8] |= failure(error);
      return;
    }
    out[8] = identityMatches;
    if (identityIndex >= 0) out[9] = (byte) identityIndex;
    try {
      ((byte[]) transferred)[0] = 0x66;
      out[10] = (byte) 0xA0;
    } catch (RuntimeException error) {
      out[10] = failure(error);
      return;
    }
    byte changes = 0;
    byte surviving = 0;
    for (short index = 0; index < (short) collisionArrays.length; index++) {
      byte[] victim = (byte[]) collisionArrays[index];
      if (victim[0] != (byte) (0x20 + index)) {
        if (changes == 0) out[12] = (byte) index;
        changes++;
      } else {
        surviving++;
      }
    }
    out[11] = changes;
    out[14] = surviving;
    if (identityIndex >= 0) {
      out[13] = ((byte[]) collisionArrays[identityIndex])[0];
    }
  }

  public short inspectPrivateArray(byte[] value) {
    try {
      return value.length == 1 ? (short) 0x5A30 : (short) 0x5A32;
    } catch (SecurityException expected) {
      return (short) 0x5A31;
    } catch (RuntimeException other) {
      return (short) 0x5A34;
    }
  }

  public short validControl() {
    AID caller = JCSystem.getPreviousContextAID();
    return caller != null &&
        caller.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)
        ? (short) 0x4567 : (short) 0x4568;
  }

  public void process(APDU apdu) {}
}
