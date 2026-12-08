package boundary;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

public final class NativeBoundaryApplet extends Applet {
  private byte[] persistent = new byte[16];
  private byte[] persistent2 = new byte[16];
  private byte[] transientBytes = JCSystem.makeTransientByteArray(
      (short) 16, JCSystem.CLEAR_ON_RESET);

  private NativeBoundaryApplet() { register(); }
  public static void install(byte[] b, short o, byte l) { new NativeBoundaryApplet(); }

  private static void zero(byte[] a) { Util.arrayFillNonAtomic(a, (short) 0, (short) a.length, (byte) 0); }
  private static boolean zeroed(byte[] a) {
    for (short i = 0; i < (short) a.length; i++) if (a[i] != 0) return false;
    return true;
  }
  private static void sequence(byte[] a) {
    for (short i = 0; i < (short) a.length; i++) a[i] = (byte) i;
  }
  private static boolean firstFour(byte[] a, byte x, byte y, byte z, byte w) {
    return a[0] == x && a[1] == y && a[2] == z && a[3] == w;
  }
  private static short badCopy(byte[] source, short sourceOffset,
                               byte[] destination, short destinationOffset, short length) {
    try {
      Util.arrayCopy(source, sourceOffset, destination, destinationOffset, length);
      return 1;
    } catch (ArrayIndexOutOfBoundsException expected) { return 0; }
  }
  private static short badCopyNonAtomic(byte[] source, short sourceOffset,
                                        byte[] destination, short destinationOffset, short length) {
    try {
      Util.arrayCopyNonAtomic(source, sourceOffset, destination, destinationOffset, length);
      return 1;
    } catch (ArrayIndexOutOfBoundsException expected) { return 0; }
  }

  private short utilMatrix() {
    sequence(persistent); zero(transientBytes);
    if (Util.arrayCopy(persistent, (short) 0, transientBytes, (short) 0, (short) 4) != 4 ||
        !firstFour(transientBytes, (byte) 0, (byte) 1, (byte) 2, (byte) 3)) return 0x6101;
    Util.arrayFillNonAtomic(persistent, (short) 0, (short) 4, (byte) 0x55);
    if (Util.arrayCopyNonAtomic(persistent, (short) 0, transientBytes, (short) 4,
                                (short) 4) != 8 ||
        !firstFour(persistent, (byte) 0x55, (byte) 0x55, (byte) 0x55, (byte) 0x55) ||
        transientBytes[4] != 0x55 || transientBytes[7] != 0x55) return 0x6102;

    byte[] overlap = {1, 2, 3, 4};
    Util.arrayCopyNonAtomic(overlap, (short) 0, overlap, (short) 1, (short) 3);
    if (!firstFour(overlap, (byte) 1, (byte) 1, (byte) 2, (byte) 3)) return 0x6103;
    Util.arrayCopy(overlap, (short) 1, overlap, (short) 0, (short) 3);
    if (!firstFour(overlap, (byte) 1, (byte) 2, (byte) 3, (byte) 3)) return 0x6104;
    byte[] same = {7, 8};
    if (Util.arrayCopy(same, (short) 0, same, (short) 0, (short) 2) != 2 ||
        same[0] != 7 || same[1] != 8) return 0x6105;

    zero(persistent);
    if (badCopy(persistent, (short) 32767, transientBytes, (short) 0, (short) 1) != 0 ||
        badCopy(transientBytes, (short) 0, persistent, (short) 32767, (short) 1) != 0 ||
        badCopy(persistent, (short) 0, transientBytes, (short) 0, (short) -32768) != 0 ||
        badCopyNonAtomic(persistent, (short) 0, transientBytes, (short) 0, (short) 32767) != 0 ||
        badCopyNonAtomic(persistent, (short) 0, transientBytes, (short) 0, (short) -1) != 0 ||
        !zeroed(persistent)) return 0x6106;

    try {
      Util.arrayFill(persistent, (short) 0, (short) 32767, (byte) 0x66);
      return 0x6107;
    } catch (ArrayIndexOutOfBoundsException expected) { }
    try {
      Util.arrayFillNonAtomic(persistent, (short) 32767, (short) 1, (byte) 0x66);
      return 0x6108;
    } catch (ArrayIndexOutOfBoundsException expected) { }
    if (!zeroed(persistent)) return 0x6109;
    if (Util.arrayFill(persistent, (short) 12, (short) 4, (byte) 0x66) != 16 ||
        persistent[11] != 0 || persistent[12] != 0x66 || persistent[15] != 0x66 ||
        Util.arrayFillNonAtomic(transientBytes, (short) 15, (short) 1, (byte) 0x77) != 16 ||
        transientBytes[15] != 0x77) return 0x610A;

    transientBytes[0] = 0x12; transientBytes[1] = 0x34;
    if (Util.getShort(transientBytes, (short) 0) != 0x1234) return 0x610B;
    if (Util.setShort(persistent, (short) 14, (short) -32768) != 16 ||
        persistent[14] != (byte) 0x80 || persistent[15] != 0) return 0x610C;
    try { Util.getShort(persistent, (short) 15); return 0x610D; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    try { Util.setShort(persistent, (short) 32767, (short) 1); return 0x610E; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    return 0x7020;
  }

  private short apduMatrix(APDU apdu) {
    if (apdu.setIncomingAndReceive() != 4 || apdu.receiveBytes((short)5) != 0) return 0x6201;
    byte[] buffer = apdu.getBuffer();
    return buffer[5] == 1 && buffer[6] == 2 && buffer[7] == 3 && buffer[8] == 4
        ? (short)0x7030 : (short)0x6205;
  }

  private short apduReceiveMatrix(APDU apdu, boolean high) {
    if (apdu.setIncomingAndReceive() != 4) return 0x6204;
    try {
      apdu.receiveBytes(high ? (short)32767 : (short)-1);
      return high ? (short)0x6202 : (short)0x6203;
    } catch (APDUException expected) { }
    return high ? (short)0x7034 : (short)0x7033;
  }

  private short apduLengthMatrix(APDU apdu) {
    zero(persistent);
    try { apdu.setOutgoingLength((short) -1); return 0x6211; }
    catch (APDUException expected) { }
    try { apdu.setOutgoingLength((short) 32767); return 0x6212; }
    catch (APDUException expected) { }
    if (!zeroed(persistent)) return 0x6213;
    return 0x7031;
  }

  private short apduSendMatrix(APDU apdu) {
    zero(transientBytes); zero(persistent);
    short outgoing = apdu.setOutgoing();
    if (outgoing < 4) return 0x6221;
    apdu.setOutgoingLength((short) 4);
    try { apdu.sendBytes((short) 0, (short) -1); return 0x6222; }
    catch (APDUException expected) { }
    try { apdu.sendBytesLong(transientBytes, (short) 32767, (short) 1); return 0x6223; }
    catch (APDUException expected) { }
    try { apdu.sendBytesLong(transientBytes, (short) 0, (short) 32767); return 0x6224; }
    catch (APDUException expected) { }
    if (!zeroed(persistent)) return 0x6225;
    return 0x7032;
  }

  private short pinMatrix() {
    OwnerPIN pin = new OwnerPIN((byte) 3, (byte) 4);
    byte[] correct = {1, 2, 3, 4};
    byte[] wrong = {1, 2, 3, 5};
    pin.update(correct, (short) 0, (byte) 4);
    if (pin.getTriesRemaining() != 3 || pin.isValidated()) return 0x6301;
    try { pin.check(correct, (short) 32767, (byte) 4); return 0x6302; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    // The native range check consumed one durable try before rejecting the offset.
    if (pin.getTriesRemaining() != 2 || pin.isValidated()) return 0x630C;
    // A length mismatch is handled by the OwnerPIN ROM before native comparison.
    if (pin.check(correct, (short) 0, (byte) -1) ||
        pin.getTriesRemaining() != 1 || pin.isValidated()) return 0x6303;
    pin.resetAndUnblock();
    try { pin.update(correct, (short) 32767, (byte) 4); return 0x630D; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    if (!pin.check(correct, (short) 0, (byte) 4) || !pin.isValidated()) return 0x630E;
    pin.resetAndUnblock();
    if (pin.getTriesRemaining() != 3 || pin.isValidated()) return 0x6304;
    JCSystem.beginTransaction();
    if (pin.check(wrong, (short) 0, (byte) 4) ||
        pin.getTriesRemaining() != 2 || pin.isValidated()) return 0x6305;
    JCSystem.abortTransaction();
    if (pin.getTriesRemaining() != 2 || pin.isValidated()) return 0x6306;
    JCSystem.beginTransaction();
    if (!pin.check(correct, (short) 0, (byte) 4) ||
        pin.getTriesRemaining() != 3 || !pin.isValidated()) return 0x6307;
    JCSystem.abortTransaction();
    if (pin.getTriesRemaining() != 3) return 0x630F;
    boolean validatedRolledBack = !pin.isValidated();
    pin.reset(); pin.resetAndUnblock();
    if (pin.check(transientBytes, (short) 0, (byte) 4)) return 0x6309;
    // Wrong-length transient input consumes a try but never validates.
    if (pin.getTriesRemaining() != 2 || pin.isValidated()) return 0x630A;
    pin.resetAndUnblock();
    Util.arrayCopy(correct, (short) 0, transientBytes, (short) 0, (short) 4);
    if (!pin.check(transientBytes, (short) 0, (byte) 4) || !pin.isValidated()) return 0x630B;
    return validatedRolledBack ? (short)0x6308 : (short)0x7040;
  }

  private short randomKeyMatrix() {
    RandomData random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
    zero(transientBytes); zero(persistent);
    try { random.nextBytes(transientBytes, (short) 32767, (short) 1); return 0x6401; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    try { random.nextBytes(transientBytes, (short) 0, (short) -32768); return 0x6402; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    try { random.nextBytes(transientBytes, (short) 0, (short) 0); return 0x6403; }
    catch (CryptoException expected) {
      if (expected.getReason() != CryptoException.ILLEGAL_VALUE) return 0x6404;
    }
    if (!zeroed(transientBytes) || !zeroed(persistent)) return 0x6405;
    if (random.nextBytes(transientBytes, (short) 1, (short) 2) != 3 ||
        transientBytes[0] != 0 || transientBytes[3] != 0) return 0x6406;
    random.generateData(persistent, (short) 0, (short) 16);

    AESKey key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
                                               KeyBuilder.LENGTH_AES_128, false);
    sequence(persistent);
    key.setKey(persistent, (short) 0);
    zero(transientBytes);
    if (key.getKey(transientBytes, (short) 0) != 16) return 0x6407;
    for (short i = 0; i < 16; i++) if (transientBytes[i] != (byte) i) return 0x6408;
    try { key.setKey(transientBytes, (short) 32767); return 0x6409; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    zero(persistent2);
    key.getKey(persistent2, (short) 0);
    for (short i = 0; i < 16; i++) if (persistent2[i] != (byte) i) return 0x640A;
    try { key.getKey(transientBytes, (short) 1); return 0x640B; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    catch (CryptoException expected) {
      if (expected.getReason() != CryptoException.ILLEGAL_VALUE) return 0x640C;
    }
    key.clearKey();
    try { key.getKey(transientBytes, (short) 0); return 0x640D; }
    catch (CryptoException expected) {
      if (expected.getReason() != CryptoException.UNINITIALIZED_KEY) return 0x640E;
    }
    key.setKey(persistent2, (short) 0);
    return 0x7050;
  }

  private short cipherMatrix() {
    AESKey key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
                                               KeyBuilder.LENGTH_AES_128, false);
    sequence(persistent2); key.setKey(persistent2, (short) 0);
    Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
    zero(persistent); Util.arrayFillNonAtomic(transientBytes, (short) 0, (short) 16, (byte) 0x5A);
    cipher.init(key, Cipher.MODE_ENCRYPT);
    try { cipher.doFinal(persistent, (short) 32767, (short) 16, transientBytes, (short) 0); return 0x6501; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    try { cipher.doFinal(persistent, (short) 0, (short) -1, transientBytes, (short) 0); return 0x6502; }
    catch (CryptoException expected) { }
    catch (ArrayIndexOutOfBoundsException expected) { }
    try { cipher.doFinal(persistent, (short) 0, (short) 16, transientBytes, (short) -1); return 0x6503; }
    catch (ArrayIndexOutOfBoundsException expected) { }
    for (short i = 0; i < 16; i++) if (transientBytes[i] != 0x5A) return 0x6504;
    if (cipher.doFinal(persistent, (short) 0, (short) 16, transientBytes, (short) 0) != 16)
      return 0x6505;
    cipher.init(key, Cipher.MODE_DECRYPT);
    if (cipher.doFinal(transientBytes, (short) 0, (short) 16, persistent2, (short) 0) != 16 ||
        !zeroed(persistent2)) return 0x6506;
    zero(persistent);
    cipher.init(key, Cipher.MODE_ENCRYPT);
    if (cipher.doFinal(persistent, (short) 0, (short) 16, persistent, (short) 0) != 16)
      return 0x6507;
    cipher.init(key, Cipher.MODE_DECRYPT);
    if (cipher.doFinal(persistent, (short) 0, (short) 16, persistent, (short) 0) != 16 ||
        !zeroed(persistent)) return 0x6508;
    return 0x7060;
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    short result;
    try {
      switch (buffer[1]) {
      case 0x20: result = utilMatrix(); break;
      case 0x30: result = apduMatrix(apdu); break;
      case 0x31: result = apduLengthMatrix(apdu); break;
      case 0x32: result = apduSendMatrix(apdu); break;
      case 0x33: result = apduReceiveMatrix(apdu, false); break;
      case 0x34: result = apduReceiveMatrix(apdu, true); break;
      case 0x40: result = pinMatrix(); break;
      case 0x50: result = randomKeyMatrix(); break;
      case 0x60: result = cipherMatrix(); break;
      case 0x10: result = 0x7010; break;
      default: result = 0x6E00; break;
      }
    } catch (CryptoException e) { result = (short) (0x6600 | e.getReason());
    } catch (APDUException e) { result = (short) (0x6700 | e.getReason());
    } catch (SecurityException e) { result = 0x6801;
    } catch (ArrayIndexOutOfBoundsException e) { result = 0x6810;
    } catch (ArrayStoreException e) { result = 0x6811;
    } catch (ArithmeticException e) { result = 0x6812;
    } catch (ClassCastException e) { result = 0x6813;
    } catch (NegativeArraySizeException e) { result = 0x6814;
    } catch (NullPointerException e) { result = 0x6815;
    } catch (RuntimeException e) { result = 0x6802; }
    buffer[0] = (byte) (result >> 8); buffer[1] = (byte) result;
    if (result == 0x7032) {
      buffer[2] = 0; buffer[3] = 0;
      apdu.sendBytes((short) 0, (short) 4);
    } else {
      apdu.setOutgoingAndSend((short) 0, (short) 2);
    }
  }
}
