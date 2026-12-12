package execbudget;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.MessageDigest;
import javacardx.security.SensitiveResult;

/**
 * RV-20261106-14: interpreted infinite loops that only the VM execution
 * budget can stop. INS 01 opens a transaction, increments a persistent
 * counter and spins; INS 02 spins three frames deep; INS 03 returns the
 * counter and the transaction depth, so a following command shows that the
 * transaction was aborted and the VM recovered in the same process.
 * Install data 01 makes install() spin, which only the 5 s install budget
 * can stop (the ARM applet budget is an hour).
 * RV-20261106-26: INS 04 stores persistent boolean[] arrays of length 0, 1
 * and 5 (true; true,false,true,true,false); INS 05 returns their lengths and
 * elements as bytes, so they can be compared across a restart.
 * RV-20261106-25 / FLT-02: INS 06 sets a SensitiveResult with a valid call,
 * repeats the call with a null array (native argument conversion throws) and
 * asserts the old value again, then makes a valid follow-up call. One byte per
 * assertion, 01 if it held and 00 if it threw: expected 01 00 01 01 00 01.
 */
public final class ExecutionBudgetApplet extends Applet {
  private short counter;
  private short spins;
  private static short installSpins;
  private boolean[] flags0;
  private boolean[] flags1;
  private boolean[] flags5;

  public static void install(byte[] array, short offset, byte length) {
    // This VM passes only the install parameters; GPPro wraps them as C9 01 xx.
    if ((length == 1 && array[offset] == 1) ||
        (length == 3 && array[offset] == (byte) 0xC9 &&
         array[(short) (offset + 1)] == 1 && array[(short) (offset + 2)] == 1)) {
      for (;;) {
        installSpins++;
      }
    }
    new ExecutionBudgetApplet().register();
  }

  private static byte holds(short value) {
    try {
      SensitiveResult.assertEquals(value);
      return 1;
    } catch (SecurityException unassigned) {
      return 0;
    }
  }

  private void spin() {
    for (;;) {
      spins++;
    }
  }

  private void nested(byte depth) {
    if (depth == 0) {
      spin();
    } else {
      nested((byte) (depth - 1));
    }
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    switch (buffer[ISO7816.OFFSET_INS]) {
      case 0x01:
        JCSystem.beginTransaction();
        counter++;
        spin();
        return;
      case 0x02:
        nested((byte) 3);
        return;
      case 0x03:
        Util.setShort(buffer, (short) 0, counter);
        buffer[2] = JCSystem.getTransactionDepth();
        apdu.setOutgoingAndSend((short) 0, (short) 3);
        return;
      case 0x04:
        flags0 = new boolean[0];
        flags1 = new boolean[] {true};
        flags5 = new boolean[] {true, false, true, true, false};
        return;
      case 0x05: {
        if (flags5 == null) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        short offset = 0;
        buffer[offset++] = (byte) flags0.length;
        buffer[offset++] = (byte) flags1.length;
        buffer[offset++] = flags1[0] ? (byte) 1 : (byte) 0;
        buffer[offset++] = (byte) flags5.length;
        for (short i = 0; i < flags5.length; i++) {
          buffer[offset++] = flags5[i] ? (byte) 1 : (byte) 0;
        }
        apdu.setOutgoingAndSend((short) 0, offset);
        return;
      }
      case 0x06: {
        MessageDigest digest =
            MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        byte[] none = null;
        Util.arrayCompare(buffer, (short) 0, buffer, (short) 0, (short) 1);
        buffer[16] = holds((short) 0);
        try {
          Util.arrayCompare(none, (short) 0, buffer, (short) 0, (short) 1);
        } catch (NullPointerException expected) {
        }
        buffer[17] = holds((short) 0);
        Util.arrayCompare(buffer, (short) 0, buffer, (short) 0, (short) 1);
        buffer[18] = holds((short) 0);
        digest.doFinal(buffer, (short) 0, (short) 1, buffer, (short) 32);
        buffer[19] = holds((short) 32);
        try {
          digest.doFinal(buffer, (short) 0, (short) 1, none, (short) 0);
        } catch (NullPointerException expected) {
        }
        buffer[20] = holds((short) 32);
        digest.doFinal(buffer, (short) 0, (short) 1, buffer, (short) 32);
        buffer[21] = holds((short) 32);
        apdu.setOutgoingAndSend((short) 16, (short) 6);
        return;
      }
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }
}
