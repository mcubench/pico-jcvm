package exfield;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.CardException;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.PINException;
import javacard.framework.UserException;
import javacard.security.CryptoException;

/**
 * RV-20261106-30: custom exceptions whose first instance field is a byte,
 * short, int or reference. INS 01 P1=kind P2=mode throws one:
 * mode 0 catches it by its exact class, mode 1 by RuntimeException, and
 * mode 2 leaves it uncaught (the card answers 6F00). INS 02 answers 01 so a
 * following APDU can be checked. INS 03 P1=0 (CardException) or 1
 * (CardRuntimeException) writes a new reason inside a transaction and aborts it;
 * the reason is outside transactions, so the answer is its new low byte (34).
 */
public final class ExceptionFieldApplet extends Applet {
  static final class ByteFirst extends RuntimeException {
    byte value = (byte) 0x5A;
  }

  static final class ShortFirst extends RuntimeException {
    short value = (short) 0x1234;
  }

  static final class IntFirst extends RuntimeException {
    int value = 0x12345678;
  }

  static final class RefFirst extends RuntimeException {
    Object value = new byte[1];
  }

  public static void install(byte[] array, short offset, byte length) {
    new ExceptionFieldApplet().register();
  }

  private static RuntimeException create(byte kind) {
    switch (kind) {
      case 0: return new ByteFirst();
      case 1: return new ShortFirst();
      case 2: return new IntFirst();
      case 3: return new RefFirst();
      default: ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2); return null;
    }
  }

  private static byte exact(byte kind, RuntimeException thrown) {
    try {
      throw thrown;
    } catch (ByteFirst caught) {
      return kind == 0 && caught.value == (byte) 0x5A ? (byte) 1 : (byte) 0x10;
    } catch (ShortFirst caught) {
      return kind == 1 && caught.value == (short) 0x1234 ? (byte) 1 : (byte) 0x11;
    } catch (IntFirst caught) {
      return kind == 2 && caught.value == 0x12345678 ? (byte) 1 : (byte) 0x12;
    } catch (RefFirst caught) {
      return kind == 3 && caught.value instanceof byte[] ? (byte) 1 : (byte) 0x13;
    }
  }

  private static byte abortedReasonWrite(byte kind) {
    if (kind == 2) return (byte) new PINException((short) 0x1237).getReason();
    if (kind == 4) return (byte) (new SecurityException() != null ? 0x3C : 0);
    if (kind == 3) return (byte) new CryptoException((short) 0x1238).getReason();
    CardException card = new UserException((short) 0xFEDC);
    CardRuntimeException runtime = new ISOException((short) 0xFEDC);
    JCSystem.beginTransaction();
    if (kind == 0) card.setReason((short) 0x1234);
    else runtime.setReason((short) 0x1234);
    JCSystem.abortTransaction();
    return (byte) (kind == 0 ? card.getReason() : runtime.getReason());
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte kind = buffer[ISO7816.OFFSET_P1];
    byte result;
    switch (buffer[ISO7816.OFFSET_INS]) {
      case 0x01:
        RuntimeException thrown = create(kind);
        switch (buffer[ISO7816.OFFSET_P2]) {
          case 0:
            result = exact(kind, thrown);
            break;
          case 1:
            try {
              throw thrown;
            } catch (RuntimeException caught) {
              result = caught == thrown ? (byte) 2 : (byte) 0x20;
            }
            break;
          case 2:
            throw thrown;
          default:
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            return;
        }
        break;
      case 0x02:
        result = 1;
        break;
      case 0x03:
        result = abortedReasonWrite(kind);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        return;
    }
    buffer[0] = result;
    apdu.setOutgoingAndSend((short) 0, (short) 1);
  }
}
