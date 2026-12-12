package execbudget;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * RV-20261106-14: interpreted infinite loops that only the VM execution
 * budget can stop. INS 01 opens a transaction, increments a persistent
 * counter and spins; INS 02 spins three frames deep; INS 03 returns the
 * counter and the transaction depth, so a following command shows that the
 * transaction was aborted and the VM recovered in the same process.
 * Install data 01 makes install() spin, which only the 5 s install budget
 * can stop (the ARM applet budget is an hour).
 */
public final class ExecutionBudgetApplet extends Applet {
  private short counter;
  private short spins;
  private static short installSpins;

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
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }
}
