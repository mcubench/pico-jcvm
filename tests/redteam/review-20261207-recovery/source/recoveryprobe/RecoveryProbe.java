package recoveryprobe;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;

/** Generated review applet: put a known native allocation reset inside a transaction. */
public final class RecoveryProbe extends Applet {
  private Object direct;
  private Object[] pressure;
  private byte[] transactionReference;
  private byte[] persistentData;
  private byte[] source;
  private byte[] destination;
  private byte[] pattern;
  private byte persistentValue;

  private RecoveryProbe() {
    persistentData = new byte[] {1, 2, 3, 4};
    persistentValue = 0x11;
    register();
  }

  public static void install(byte[] data, short offset, byte length) {
    new RecoveryProbe();
  }

  private void query(APDU apdu) {
    byte[] out = apdu.getBuffer();
    out[0] = persistentValue;
    out[1] = persistentData[0];
    out[2] = transactionReference == null ? (byte) 0 : (byte) 1;
    out[3] = transactionReference == null ? (byte) 0 : (byte) transactionReference.length;
    out[4] = transactionReference == null ? (byte) 0 : transactionReference[0];
    out[5] = direct == null ? (byte) 0 : (byte) 1;
    out[6] = source == null ? (byte) 0 : (byte) 1;
    out[7] = destination == null ? (byte) 0 : (byte) 1;
    out[8] = destination == null ? (byte) 0 : destination[0];
    apdu.setOutgoingAndSend((short) 0, (short) 9);
  }

  private void resourceResponse(APDU apdu, short reason, short count) {
    byte[] out = apdu.getBuffer();
    Util.setShort(out, (short) 0, reason);
    Util.setShort(out, (short) 2, count);
    apdu.setOutgoingAndSend((short) 0, (short) 4);
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] in = apdu.getBuffer();
    short length = apdu.setIncomingAndReceive();
    if (length == 0) {
      query(apdu);
      return;
    }
    short size = Util.getShort(in, ISO7816.OFFSET_CDATA);
    byte operation = in[ISO7816.OFFSET_P1];
    short count = 0;
    short reason = 0;
    try {
      switch (operation) {
        case 10:
          source = new byte[size];
          destination = new byte[size];
          pattern = JCSystem.makeTransientByteArray((short) 1,
              JCSystem.CLEAR_ON_RESET);
          pattern[0] = 0x5A;
          break;
        case 11:
          pressure = new Object[160];
          short limit = size > 0 && size < (short) pressure.length
              ? size : (short) pressure.length;
          try {
            for (count = 0; count < limit; count++) {
              pressure[count] = JCSystem.makeTransientByteArray((short) 1024,
                  JCSystem.CLEAR_ON_RESET);
            }
          } catch (SystemException e) {
            reason = e.getReason();
          }
          resourceResponse(apdu, reason, count);
          return;
        case 20:
          JCSystem.beginTransaction();
          persistentValue = 0x55;
          persistentData[0] = 5;
          transactionReference = new byte[] {0x5C, 0x5C};
          Util.arrayCopyNonAtomic(source, (short) 0, destination, (short) 0, size);
          JCSystem.commitTransaction();
          break;
        case 30:
          persistentValue = 0x11;
          persistentData[0] = 1;
          transactionReference = null;
          direct = null;
          break;
        case 31:
          JCSystem.beginTransaction();
          persistentValue = 0x22;
          persistentData[0] = 2;
          transactionReference = new byte[] {0x5A, 0x5A};
          JCSystem.commitTransaction();
          break;
        case 32:
          persistentValue = 0x33;
          persistentData[0] = 3;
          transactionReference = null;
          direct = null;
          break;
        case 33:
          JCSystem.beginTransaction();
          persistentValue = 0x44;
          persistentData[0] = 4;
          transactionReference = new byte[] {0x5B, 0x5B};
          direct = new byte[size];
          JCSystem.commitTransaction();
          break;
        case 34:
          break;
        case 40:
          direct = null;
          transactionReference = null;
          pressure = null;
          source = null;
          destination = null;
          pattern = null;
          JCSystem.requestObjectDeletion();
          break;
        default:
          break;
      }
    } catch (SystemException e) {
      if (JCSystem.getTransactionDepth() != 0) {
        JCSystem.abortTransaction();
      }
      resourceResponse(apdu, e.getReason(), count);
      return;
    }
    query(apdu);
  }
}
