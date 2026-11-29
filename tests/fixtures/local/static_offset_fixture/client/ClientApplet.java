package staticoffset.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import staticoffset.lib.Statics;

/**
 * Writes one short static of another package and reads both back.
 * INS 30: FIRST = P1P2. INS 31: SECOND = P1P2. Response: FIRST, SECOND,
 * REF-is-null flag, outcome (00 ok, 03 SecurityException, 02 other).
 */
public final class ClientApplet extends Applet {
  private ClientApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ClientApplet();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte ins = buffer[ISO7816.OFFSET_INS];
    short value = (short) (((buffer[ISO7816.OFFSET_P1] & 0xFF) << 8)
        | (buffer[ISO7816.OFFSET_P2] & 0xFF));
    byte outcome = 0;
    short first = 0;
    short second = 0;
    byte refNull = 0;
    try {
      if (ins == (byte) 0x30) {
        Statics.FIRST = value;
      } else if (ins == (byte) 0x31) {
        Statics.SECOND = value;
      }
      first = Statics.FIRST;
      second = Statics.SECOND;
      refNull = Statics.REF == null ? (byte) 1 : (byte) 0;
    } catch (SecurityException e) {
      outcome = 0x03;
    } catch (RuntimeException e) {
      outcome = 0x02;
    }
    buffer[0] = (byte) (first >> 8);
    buffer[1] = (byte) first;
    buffer[2] = (byte) (second >> 8);
    buffer[3] = (byte) second;
    buffer[4] = refNull;
    buffer[5] = outcome;
    apdu.setOutgoingAndSend((short) 0, (short) 6);
  }
}
