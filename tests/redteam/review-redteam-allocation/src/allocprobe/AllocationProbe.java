package allocprobe;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacardx.framework.util.ArrayLogic;

public final class AllocationProbe extends Applet {
  private short[] memoryWords;
  private Object direct;
  private Object transientResult;
  private Object[] pressure;
  private byte[] source;
  private byte[] destination;
  private byte[] pattern;

  private AllocationProbe() {
    memoryWords = JCSystem.makeTransientShortArray((short)2,
        JCSystem.CLEAR_ON_RESET);
    register();
  }

  public static void install(byte[] data, short offset, byte length) {
    new AllocationProbe();
  }

  private short response(APDU apdu, short reason, short count) {
    byte[] out = apdu.getBuffer();
    Util.setShort(out, (short)0, reason);
    Util.setShort(out, (short)2, count);
    JCSystem.getAvailableMemory(memoryWords, (short)0,
        JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
    Util.setShort(out, (short)4, memoryWords[0]);
    Util.setShort(out, (short)6, memoryWords[1]);
    apdu.setOutgoingAndSend((short)0, (short)8);
    return 0;
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] in = apdu.getBuffer();
    short length = apdu.setIncomingAndReceive();
    if (length == 0) {
      response(apdu, (short)0, (short)0);
      return;
    }
    short size = Util.getShort(in, ISO7816.OFFSET_CDATA);
    byte operation = in[ISO7816.OFFSET_P1];
    byte kind = in[ISO7816.OFFSET_P2];
    short count = 0;
    short reason = 0;
    try {
      switch (operation) {
        case 1:
          if (kind == 0) direct = new byte[size];
          else if (kind == 1) direct = new short[size];
          else if (kind == 2) direct = new int[size];
          else direct = new Object[size];
          break;
        case 2:
          if (kind == 0) transientResult = JCSystem.makeTransientBooleanArray(
              size, JCSystem.CLEAR_ON_RESET);
          else if (kind == 1) transientResult = JCSystem.makeTransientByteArray(
              size, JCSystem.CLEAR_ON_RESET);
          else transientResult = JCSystem.makeTransientShortArray(
              size, JCSystem.CLEAR_ON_RESET);
          break;
        case 3:
          if (kind == 3) {
            Object[] global = (Object[])JCSystem.makeGlobalArray(
                JCSystem.ARRAY_TYPE_OBJECT, size);
            global[0] = this;
          } else {
            byte[] global = (byte[])JCSystem.makeGlobalArray(
                JCSystem.ARRAY_TYPE_BYTE, size);
            global[0] = 1;
          }
          break;
        case 10:
          source = new byte[size];
          destination = new byte[size];
          pattern = JCSystem.makeTransientByteArray((short)1,
              JCSystem.CLEAR_ON_RESET);
          pattern[0] = 0x5a;
          break;
        case 11:
          pressure = new Object[160];
          short limit = size > 0 && size < (short)pressure.length
              ? size : (short)pressure.length;
          try {
            for (count = 0; count < limit; count++) {
              pressure[count] = JCSystem.makeTransientByteArray((short)1024,
                  JCSystem.CLEAR_ON_RESET);
            }
          } catch (SystemException e) {
            reason = e.getReason();
          }
          break;
        case 12:
          direct = null;
          transientResult = null;
          break;
        case 13:
          direct = null;
          transientResult = null;
          pressure = null;
          source = null;
          destination = null;
          pattern = null;
          JCSystem.requestObjectDeletion();
          break;
        case 20:
          Util.arrayCopyNonAtomic(source, (short)0, destination, (short)0, size);
          break;
        case 21:
          Util.arrayFillNonAtomic(destination, (short)0, size, (byte)0x5a);
          break;
        case 22:
          ArrayLogic.arrayCopyRepack(source, (short)0, size, destination, (short)0);
          break;
        case 23:
          ArrayLogic.arrayFillGeneric(destination, (short)0, size, pattern, (short)0);
          break;
        case 24:
          ArrayLogic.arrayCopyRepackNonAtomic(source, (short)0, size,
              destination, (short)0);
          break;
        case 25:
          ArrayLogic.arrayFillGenericNonAtomic(destination, (short)0, size,
              pattern, (short)0);
          break;
        case 30:
          for (short i = 0; i < (short)destination.length; i++) {
            if (destination[i] != 0) reason = 1;
          }
          break;
        default:
          break;
      }
    } catch (SystemException e) {
      reason = e.getReason();
    }
    response(apdu, reason, count);
  }
}
