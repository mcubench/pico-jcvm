package execbudget;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacardx.framework.util.UtilException;
import javacardx.apdu.ExtendedLength;
import javacardx.framework.util.ArrayLogic;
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
 * RV-20261106-48: INS 07 runs the ArrayLogic.arrayCopyRepack matrix (six
 * width directions, rejections leaving the destination unchanged, overlap,
 * zero length, atomic persistent copy) and returns 01 per passing case.
 * RV-20261106-41: INS 08 (send 4 data bytes) checks APDU.receiveBytes state
 * and offsets after full reception: before reception, -1, buffer length + 1,
 * buffer length, 5, and after setOutgoing. Returns the APDUException reason or
 * the returned length per call: expected 01 04 02 02 00 00 01.
 * RV-20261106-42 (the applet implements ExtendedLength): INS 09 P1=00 sends a
 * 1000-byte response (byte i = i & 0xFF); P1=01 returns the APDUException
 * reason of setOutgoingLength(1023) (03, BAD_LENGTH) after retrying with 1.
 * RV-20261106-54: INS 0A allocates 32,000-byte CLEAR_ON_DESELECT byte arrays until
 * allocation fails and returns the SystemException reason (expected 02,
 * NO_TRANSIENT_SPACE) and how many succeeded. The arrays are unreachable after
 * the APDU; INS 0B requests object deletion, after which a repeat must reach
 * the same count again (deletion is request-gated on this VM).
 * RV-20261106-47: INS 0C P1=00 creates objects inside a transaction (a
 * transient and a persistent array, one returned from a callee), aliases them
 * in locals, a pre-existing transient Object[] and a persistent field, aborts,
 * and returns 01 per reference that became null (persistent field: restored
 * to its earlier value) plus 01 if a preexisting object stayed usable.
 * Expected 01 01 01 01 01 01. After INS 0B, P1=01 allocates the same shapes
 * again and returns 01 if they hold no residual contents.
 */
public final class ExecutionBudgetApplet extends Applet implements ExtendedLength {
  private short counter;
  private short spins;
  private static short installSpins;
  private short[] packed;
  private Object stash;
  private Object[] holder;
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

  /** The APDUException reason, or the returned length if it returns. */
  private static byte receiveReason(APDU apdu, short offset) {
    try {
      return (byte) apdu.receiveBytes(offset);
    } catch (APDUException e) {
      return (byte) e.getReason();
    }
  }

  private static byte[] createFilled() {
    byte[] created = new byte[8];
    Util.arrayFillNonAtomic(created, (short) 0, (short) 8, (byte) 0x5A);
    return created;
  }

  private short abortedReferences(byte[] out) {
    if (holder == null) {
      holder = JCSystem.makeTransientObjectArray((short) 2,
          JCSystem.CLEAR_ON_DESELECT);
    }
    byte[] before = new byte[1];
    stash = before;
    JCSystem.beginTransaction();
    byte[] transientArray = JCSystem.makeTransientByteArray((short) 16,
        JCSystem.CLEAR_ON_DESELECT);
    Util.arrayFillNonAtomic(transientArray, (short) 0, (short) 16, (byte) 0xA5);
    byte[] fromCallee = createFilled();
    byte[] alias = fromCallee;
    holder[0] = transientArray;
    stash = fromCallee;
    JCSystem.abortTransaction();
    out[0] = ok(transientArray == null);
    out[1] = ok(fromCallee == null);
    out[2] = ok(alias == null);
    out[3] = ok(holder[0] == null);
    out[4] = ok(stash == before);
    before[0] = 7;
    out[5] = ok(before[0] == 7);
    return 6;
  }

  private short freshContents(byte[] out) {
    byte[] transientArray = JCSystem.makeTransientByteArray((short) 16,
        JCSystem.CLEAR_ON_DESELECT);
    byte[] persistent = new byte[8];
    byte residue = 0;
    for (short i = 0; i < 16; i++) residue |= transientArray[i];
    for (short i = 0; i < 8; i++) residue |= persistent[i];
    out[0] = ok(residue == 0);
    return 1;
  }

  private static byte ok(boolean condition) {
    return condition ? (byte) 1 : (byte) 0;
  }

  /** 1 if the copy throws UtilException ILLEGAL_VALUE, 2 for AIOOBE, else 0. */
  private static byte rejection(Object src, short srcLen, Object dest,
                                short destOff) {
    try {
      ArrayLogic.arrayCopyRepackNonAtomic(src, (short) 0, srcLen, dest, destOff);
    } catch (UtilException e) {
      return e.getReason() == UtilException.ILLEGAL_VALUE ? (byte) 1 : (byte) 0;
    } catch (ArrayIndexOutOfBoundsException e) {
      return 2;
    }
    return 0;
  }

  private short repackMatrix(byte[] out) {
    byte[] b = {1, 2, 3, 4};
    short[] s = {0x0102, 0x0304};
    int[] i = {0x01020304};
    short n = 0;
    short[] s3 = {0x7777, 0x7777, 0x7777};
    short r = ArrayLogic.arrayCopyRepackNonAtomic(b, (short) 0, (short) 4, s3, (short) 1);
    out[n++] = ok(r == 3 && s3[0] == 0x7777 && s3[1] == 0x0102 && s3[2] == 0x0304);
    int[] i1 = new int[1];
    r = ArrayLogic.arrayCopyRepackNonAtomic(b, (short) 0, (short) 4, i1, (short) 0);
    out[n++] = ok(r == 1 && i1[0] == 0x01020304);
    byte[] b4 = new byte[4];
    r = ArrayLogic.arrayCopyRepackNonAtomic(s, (short) 0, (short) 2, b4, (short) 0);
    out[n++] = ok(r == 4 && Util.arrayCompare(b4, (short) 0, b, (short) 0, (short) 4) == 0);
    i1[0] = 0;
    r = ArrayLogic.arrayCopyRepackNonAtomic(s, (short) 0, (short) 2, i1, (short) 0);
    out[n++] = ok(r == 1 && i1[0] == 0x01020304);
    Util.arrayFillNonAtomic(b4, (short) 0, (short) 4, (byte) 0);
    r = ArrayLogic.arrayCopyRepackNonAtomic(i, (short) 0, (short) 1, b4, (short) 0);
    out[n++] = ok(r == 4 && Util.arrayCompare(b4, (short) 0, b, (short) 0, (short) 4) == 0);
    short[] s2 = new short[2];
    r = ArrayLogic.arrayCopyRepackNonAtomic(i, (short) 0, (short) 1, s2, (short) 0);
    out[n++] = ok(r == 2 && s2[0] == 0x0102 && s2[1] == 0x0304);
    // Rejections: partial element, no room, negative offset, unsupported type.
    s2[0] = 0x5555;
    s2[1] = 0x5555;
    out[n++] = ok(rejection(b, (short) 3, s2, (short) 0) == 1 && s2[0] == 0x5555 && s2[1] == 0x5555);
    out[n++] = ok(rejection(b, (short) 4, s2, (short) 1) == 2 && s2[0] == 0x5555 && s2[1] == 0x5555);
    out[n++] = ok(rejection(b, (short) 2, s2, (short) -1) == 2 && s2[0] == 0x5555);
    out[n++] = ok(rejection(new boolean[2], (short) 2, b4, (short) 0) == 1);
    // Overlap within one array copies as if through a temporary array.
    byte[] o = {1, 2, 3, 4, 5};
    r = ArrayLogic.arrayCopyRepackNonAtomic(o, (short) 0, (short) 4, o, (short) 1);
    out[n++] = ok(r == 5 && o[0] == 1 && o[1] == 1 && o[2] == 2 && o[3] == 3 && o[4] == 4);
    r = ArrayLogic.arrayCopyRepackNonAtomic(b, (short) 0, (short) 0, s2, (short) 1);
    out[n++] = ok(r == 1 && s2[0] == 0x5555 && s2[1] == 0x5555);
    // Atomic copy into a persistent array, then a valid call after rejections.
    if (packed == null) {
      packed = new short[2];
    }
    r = ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 4, packed, (short) 0);
    out[n++] = ok(r == 2 && packed[0] == 0x0102 && packed[1] == 0x0304);
    return n;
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
      case 0x08: {
        byte before = receiveReason(apdu, (short) 5);
        byte received = (byte) apdu.setIncomingAndReceive();
        short end = (short) buffer.length;
        byte negative = receiveReason(apdu, (short) -1);
        byte past = receiveReason(apdu, (short) (end + 1));
        byte atEnd = receiveReason(apdu, end);
        byte inside = receiveReason(apdu, (short) 5);
        apdu.setOutgoing();
        byte afterOutgoing = receiveReason(apdu, (short) 5);
        buffer[0] = before;
        buffer[1] = received;
        buffer[2] = negative;
        buffer[3] = past;
        buffer[4] = atEnd;
        buffer[5] = inside;
        buffer[6] = afterOutgoing;
        apdu.setOutgoingLength((short) 7);
        apdu.sendBytes((short) 0, (short) 7);
        return;
      }
      case 0x09: {
        apdu.setOutgoing();
        if (buffer[ISO7816.OFFSET_P1] == 0) {
          for (short i = 0; i < 1000; i++) {
            buffer[i] = (byte) i;
          }
          apdu.setOutgoingLength((short) 1000);
          apdu.sendBytes((short) 0, (short) 1000);
          return;
        }
        byte reason = 0;
        try {
          apdu.setOutgoingLength((short) 1023);
        } catch (APDUException e) {
          reason = (byte) e.getReason();
        }
        apdu.setOutgoingLength((short) 1);
        buffer[0] = reason;
        apdu.sendBytes((short) 0, (short) 1);
        return;
      }
      case 0x0A: {
        Object[] keep = JCSystem.makeTransientObjectArray((short) 128,
            JCSystem.CLEAR_ON_DESELECT);
        // P1 == 0: 32000-byte arrays (large-block exhaustion). P1 != 0: 1024-byte
        // arrays, which a fragmented malloc heap still serves, so capacity after
        // reclaim can be compared.
        final short size = buffer[ISO7816.OFFSET_P1] == 0 ? (short) 32000 : (short) 1024;
        byte reason = 0;
        short count = 0;
        try {
          while (count < 128) {
            keep[count] = JCSystem.makeTransientByteArray(size,
                JCSystem.CLEAR_ON_DESELECT);
            count++;
          }
        } catch (SystemException e) {
          reason = (byte) e.getReason();
        }
        buffer[0] = reason;
        buffer[1] = (byte) count;
        apdu.setOutgoingAndSend((short) 0, (short) 2);
        return;
      }
      case 0x0B:
        JCSystem.requestObjectDeletion();
        return;
      case 0x0C:
        apdu.setOutgoingAndSend((short) 0,
            buffer[ISO7816.OFFSET_P1] == 0 ? abortedReferences(buffer)
                                           : freshContents(buffer));
        return;
      case 0x07:
        apdu.setOutgoingAndSend((short) 0, repackMatrix(buffer));
        return;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }
}
