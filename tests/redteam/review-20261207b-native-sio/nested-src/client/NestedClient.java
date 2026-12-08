package client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import nestedcontract.Nested;

public final class NestedClient extends Applet {
  private static final byte[] OWN_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,1,1
  };
  private static final byte[] FIRST_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,2,1
  };
  private static final byte[] SECOND_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,3,1
  };
  private byte[] copy = new byte[2];
  private NestedClient() { register(); }
  public static void install(byte[] b, short o, byte l) { new NestedClient(); }
  private boolean callerContext() {
    AID current = JCSystem.getAID();
    return current != null && JCSystem.getPreviousContextAID() == null &&
        current.equals(OWN_AID, (short)0, (byte)OWN_AID.length) &&
        JCSystem.isAppletActive(current);
  }
  private Nested query(byte[] bytes) {
    AID aid = JCSystem.lookupAID(bytes, (short)0, (byte)bytes.length);
    return aid == null ? null :
        (Nested)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0x5A);
  }
  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    short result;
    if (!callerContext()) {
      result = 0x6E10;
    } else if (buffer[1] == 0x0D) {
      result = query(SECOND_AID) == null && callerContext() && JCSystem.getAppletShareableInterfaceObject(null, (byte)0) == null
          ? (short)0x110D : (short)0x6E11;
    } else {
      Nested nested = query(FIRST_AID);
      if (nested == null) {
        result = 0x6E12;
      } else {
        try {
          if (buffer[1] == 0x20) {
            byte[] global = nested.globalResult((byte)0);
            if (global == null) {
              result = 0x6E13;
            } else {
              Util.arrayCopyNonAtomic(global, (short)0, copy, (short)0, (short)2);
              if (!callerContext() || copy[0] != (byte)0xA5 || copy[1] != 0x5A) {
                result = 0x6E14;
              } else {
                buffer[0] = 0x11; buffer[1] = 0x20; buffer[2] = copy[0]; buffer[3] = copy[1];
                apdu.setOutgoingAndSend((short)0, (short)4); return;
              }
            }
          } else {
            result = nested.call(buffer[1], (short)0);
          }
          if (!callerContext() && result != 0x1109 && result != 0x1110) result = 0x6E15;
        } catch (ISOException expected) {
          result = buffer[1] == 9 && expected.getReason() == 0x6A89 && callerContext()
              ? (short)0x1109 : (short)0x6E16;
        } catch (SecurityException expected) {
          result = buffer[1] == 10 && callerContext() ? (short)0x1110 : (short)0x6E17;
        }
      }
    }
    buffer[0] = (byte)(result >> 8); buffer[1] = (byte)result;
    apdu.setOutgoingAndSend((short)0, (short)2);
  }
}
