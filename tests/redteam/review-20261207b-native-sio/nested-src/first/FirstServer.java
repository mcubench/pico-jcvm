package first;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import nestedcontract.Nested;

public final class FirstServer extends Applet implements Nested {
  private static final byte[] CLIENT_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,1,1
  };
  private static final byte[] OWN_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,2,1
  };
  private static final byte[] SECOND_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,3,1
  };
  private Object[] caughtKeep = JCSystem.makeTransientObjectArray(
      (short)1, JCSystem.CLEAR_ON_RESET);
  private FirstServer() { register(); }
  public static void install(byte[] b, short o, byte l) { new FirstServer(); }
  public Shareable getShareableInterfaceObject(AID client, byte parameter) {
    return parameter == 0x5A && client != null &&
        client.equals(CLIENT_AID, (short)0, (byte)CLIENT_AID.length) ? this : null;
  }
  private boolean restored() {
    AID current = JCSystem.getAID();
    AID previous = JCSystem.getPreviousContextAID();
    return current != null && previous != null &&
        current.equals(OWN_AID, (short)0, (byte)OWN_AID.length) &&
        previous.equals(CLIENT_AID, (short)0, (byte)CLIENT_AID.length);
  }
  private Nested second() {
    AID aid = JCSystem.lookupAID(SECOND_AID, (short)0, (byte)SECOND_AID.length);
    return aid == null ? null :
        (Nested)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0x5A);
  }
  public short call(byte operation, short value) {
    if (!restored()) return 0x6E21;
    Nested nested = second();
    if (nested == null) return 0x6E22;
    try {
      switch (operation) {
      case 0: return nested.call((byte)0, (short)0) == 0x3300 && restored()
          ? (short)0x2200 : (short)0x6E23;
      case 1:
        try { nested.call((byte)1, (short)0); return 0x6E24; }
        catch (ISOException expected) {
          return expected.getReason() == 0x6A88 && restored() ? (short)0x2201 : (short)0x6E25;
        }
      case 2:
        try { nested.call((byte)2, (short)0); return 0x6E26; }
        catch (SecurityException expected) { return restored() ? (short)0x2202 : (short)0x6E27; }
      case 3:
        JCSystem.beginTransaction();
        if (nested.call((byte)3, (short)7) != 0x3303 || nested.call((byte)4, (short)0) != 7 || !restored()) {
          JCSystem.abortTransaction(); return 0x6E28;
        }
        JCSystem.abortTransaction();
        return nested.call((byte)4, (short)0) == 0 && restored() ? (short)0x2203 : (short)0x6E29;
      case 4:
        JCSystem.beginTransaction();
        if (nested.call((byte)3, (short)5) != 0x3303 || !restored()) {
          JCSystem.abortTransaction(); return 0x6E2A;
        }
        JCSystem.commitTransaction();
        return nested.call((byte)4, (short)0) == 5 && restored() ? (short)0x2204 : (short)0x6E2B;
      case 5:
        JCSystem.beginTransaction();
        try {
          nested.call((byte)3, (short)6);
          nested.call((byte)2, (short)0);
          JCSystem.abortTransaction(); return 0x6E2C;
        } catch (SecurityException expected) {
          boolean intact = restored() && JCSystem.getTransactionDepth() == 1;
          JCSystem.abortTransaction();
          return intact && nested.call((byte)4, (short)0) == 5 && restored()
              ? (short)0x2205 : (short)0x6E2D;
        }
      case 6: return nested.call((byte)6, (short)0) == 0x3306 && restored()
          ? (short)0x2206 : (short)0x6E2E;
      case 7:
        try { nested.call((byte)7, (short)0); return 0x6E40; }
        catch (ISOException expected) {
          return expected.getReason() == 0x6A8A && restored()
              ? (short)0x2207 : (short)0x6E41;
        }
      case 8: return nested.call((byte)7, (short)0);
      case 9: nested.call((byte)0, (short)0); ISOException.throwIt((short)0x6A89); return 0x6E2F;
      case 10: nested.call((byte)2, (short)0); return 0x6E30;
      case 11: return nested.call((byte)4, (short)0) == 5 && restored()
          ? (short)0x220B : (short)0x6E38;
      case 12: return nested.call((byte)5, (short)0) == 0x3305 &&
          JCSystem.getAppletShareableInterfaceObject(null, (byte)0) == null && restored()
          ? (short)0x220C : (short)0x6E39;
      case 14: return nested.call((byte)1, (short)0);
      case 15: return nested.call((byte)2, (short)0);
      case 16:
        try { nested.call((byte)2, (short)0); return 0x6E42; }
        catch (SecurityException expected) {
          caughtKeep[0] = expected;
          return restored() ? (short)0x3316 : (short)0x6E43;
        }
      case 17:
        byte[] local = {(byte)0x5A};
        return local[local.length];
      case 18: return nested.call((byte)8, (short)0);
      case 19: return nested.call((byte)9, (short)0);
      case 20: return nested.call((byte)10, (short)0);
      default: return 0x6E3A;
      }
    } catch (SecurityException escaping) {
      if (operation == 10 || operation == 15) throw escaping;
      return 0x6E3B;
    }
  }
  public byte[] globalResult(byte operation) {
    if (!restored() || operation != 0) return null;
    Nested nested = second();
    if (nested == null) return null;
    byte[] result = nested.globalResult((byte)0);
    return result != null && result[0] == (byte)0xA5 && result[1] == 0x5A && restored()
        ? result : null;
  }
  public void keep(byte root, Object value) {
    Nested nested = second();
    if (nested == null) ISOException.throwIt((short)0x6E44);
    nested.keep(root, value);
    if (!restored()) ISOException.throwIt((short)0x6E45);
  }
  public void keepInGlobal(Object[] global, Object value) {
    Nested nested = second();
    if (nested == null) ISOException.throwIt((short)0x6E48);
    nested.keepInGlobal(global, value);
    if (!restored()) ISOException.throwIt((short)0x6E49);
  }
  public short kept(byte root) {
    Nested nested = second();
    if (nested == null) return 0x6E46;
    short result = nested.kept(root);
    return restored() ? result : (short)0x6E47;
  }
  public void clearKeeps() {
    caughtKeep[0] = null;
    Nested nested = second();
    if (nested != null) nested.clearKeeps();
  }
  public boolean caughtIsNull() { return caughtKeep[0] == null; }
  public void process(APDU apdu) { }
}
