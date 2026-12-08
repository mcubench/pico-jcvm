package half.review;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
public final class HalfApplet extends Applet {
  private HalfApplet() { register(); }
  public static void install(byte[] b, short o, byte l) { new HalfApplet(); }
  private static short wholeIntControl() { return 0; }
  private static short splitDupReturn() { return 0; }
  private static short splitDupRawShortReturn() { return 0; }
  private static short splitDupInsertReturn() { return 0; }
  private static short splitSwapArithmetic() { return 0; }
  private static short splitSwapReferenceReturn() { return 0; }
  private static short splitDupReferenceStore() { return 0; }
  private static short splitDupBranch() { return 0; }
  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    short outcome = 0;
    short value = 0;
    try {
      switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40: value = wholeIntControl(); break;
        case 0x41: value = splitDupReturn(); break;
        case 0x42: value = splitDupRawShortReturn(); break;
        case 0x43: value = splitDupInsertReturn(); break;
        case 0x44: value = splitSwapArithmetic(); break;
        case 0x45: value = splitSwapReferenceReturn(); break;
        case 0x46: value = splitDupReferenceStore(); break;
        case 0x47: value = splitDupBranch(); break;
        default: value = 0x1234;
      }
    } catch (SecurityException e) { outcome = 3;
    } catch (RuntimeException e) { outcome = 2; }
    buffer[0] = (byte)outcome;
    buffer[1] = (byte)(value >> 8);
    buffer[2] = (byte)value;
    apdu.setOutgoingAndSend((short)0, (short)3);
  }
}
