package sw.review;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
public final class SwitchApplet extends Applet {
  private SwitchApplet() { register(); }
  public static void install(byte[] b, short o, byte l) { new SwitchApplet(); }
  private static short lookup(short value) {
    switch (value) {
      case -100: return 0x1111;
      case 0: return 0x2222;
      case 100: return 0x3333;
      default: return 0x4444;
    }
  }
  private static short table(short value) {
    switch (value) {
      case 0: return 0x1111;
      case 1: return 0x2222;
      case 2: return 0x3333;
      default: return 0x4444;
    }
  }
  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    short value = buffer[ISO7816.OFFSET_INS] == 0x50 ?
        lookup(buffer[ISO7816.OFFSET_P1]) : table(buffer[ISO7816.OFFSET_P1]);
    buffer[0] = (byte)(value >> 8);
    buffer[1] = (byte)value;
    apdu.setOutgoingAndSend((short)0, (short)2);
  }
}
