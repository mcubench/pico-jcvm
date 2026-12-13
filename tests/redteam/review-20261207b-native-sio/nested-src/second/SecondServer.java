package second;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import nestedcontract.Nested;

public final class SecondServer extends Applet implements Nested {
  private static final byte[] FIRST_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,2,1
  };
  private static final byte[] OWN_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,3,1
  };
  private short state;
  private byte[] scratch = {(byte)0x5A,(byte)0x5A,(byte)0x5A,(byte)0x5A};
  private Object[] transientKeep = JCSystem.makeTransientObjectArray(
      (short)2, JCSystem.CLEAR_ON_RESET);
  private Object persistentKeep;
  private Object[] persistentArrayKeep = new Object[1];

  private SecondServer() { register(); }
  public static void install(byte[] b, short o, byte l) { new SecondServer(); }
  public Shareable getShareableInterfaceObject(AID client, byte parameter) {
    return parameter == 0x5A && client != null &&
        client.equals(FIRST_AID, (short)0, (byte)FIRST_AID.length) ? this : null;
  }
  private boolean validContext() {
    AID current = JCSystem.getAID();
    AID previous = JCSystem.getPreviousContextAID();
    return current != null && previous != null &&
        current.equals(OWN_AID, (short)0, (byte)OWN_AID.length) &&
        previous.equals(FIRST_AID, (short)0, (byte)FIRST_AID.length);
  }
  public short call(byte operation, short value) {
    if (!validContext()) return 0x6E31;
    switch (operation) {
    case 0: return 0x3300;
    case 1: ISOException.throwIt((short)0x6A88); return 0x6E32;
    case 2: throw new SecurityException();
    case 3: state = value; return 0x3303;
    case 4: return state;
    case 5: return JCSystem.getAppletShareableInterfaceObject(null, (byte)0) == null
        ? (short)0x3305 : (short)0x6E33;
    case 6:
      try {
        Util.arrayCopy(scratch, (short)0, scratch, (short)3, (short)2);
        return 0x6E34;
      } catch (ArrayIndexOutOfBoundsException expected) { }
      if (scratch[0] != 0x5A || scratch[1] != 0x5A || scratch[2] != 0x5A || scratch[3] != 0x5A)
        return 0x6E35;
      Util.arrayCopyNonAtomic(scratch, (short)0, scratch, (short)1, (short)3);
      return scratch[0] == 0x5A && scratch[3] == 0x5A ? (short)0x3306 : (short)0x6E36;
    case 7: throw new ISOException((short)0x6A8A);
    case 8: return scratch[scratch.length];
    // RV-20261106-02: allocation failure and timeout two frames below the client.
    case 9: { byte[] block = new byte[(short)0x3E7]; return (short)(0x3309 + block.length - 0x3E7); }
    case 10: for (;;) { state++; }
    default: return 0x6E37;
    }
  }
  public byte[] globalResult(byte operation) {
    if (!validContext() || operation != 0) return null;
    byte[] result = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)2);
    result[0] = (byte)0xA5; result[1] = 0x5A;
    return result;
  }
  public void keep(byte root, Object value) {
    if (!validContext()) ISOException.throwIt((short)0x6E40);
    switch (root) {
    case 0: transientKeep[0] = value; break;
    case 1: persistentKeep = value; break;
    case 2: persistentArrayKeep[0] = value; break;
    case 4: transientKeep[1] = value; break;
    default: ISOException.throwIt((short)0x6E41);
    }
  }
  public void keepInGlobal(Object[] global, Object value) {
    if (!validContext()) ISOException.throwIt((short)0x6E4A);
    global[0] = value;
  }
  public short kept(byte root) {
    if (!validContext()) return 0x6E42;
    switch (root) {
    case 0: return transientKeep[0] == null ? (short)1 : (short)0;
    case 1: return persistentKeep == null ? (short)1 : (short)0;
    case 2: return persistentArrayKeep[0] == null ? (short)1 : (short)0;
    case 4: return transientKeep[1] == null ? (short)1 : (short)0;
    default: return 0x6E43;
    }
  }
  public void clearKeeps() {
    transientKeep[0] = null; transientKeep[1] = null;
    persistentKeep = null; persistentArrayKeep[0] = null;
  }
  public boolean caughtIsNull() { return true; }
  public void process(APDU apdu) { }
}
