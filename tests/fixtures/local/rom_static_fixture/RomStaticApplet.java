package romstatic.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import org.globalplatform.PlateformeGlobale;

/**
 * Security regression fixture for gaps G2 and G3
 * (docs/security/check-inventory.md): an uploaded applet reaches the ROM
 * array org.globalplatform.PlateformeGlobale.bGP_AID through an external
 * getstatic_a. The array is JCRE-owned, so the firewall must reject both
 * reading and writing its contents (JCRE 6.1.6, 6.2.8).
 *
 * INS 20 P1 = index: read one byte. INS 21 P1 = index, P2 = value: write.
 * INS 22: array length. Response: outcome, value. 00 vv = access succeeded;
 * 03 = SecurityException; 05 = NullPointerException; 06 = index out of
 * bounds; 02 = other RuntimeException.
 */
public final class RomStaticApplet extends Applet {
  private RomStaticApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new RomStaticApplet();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) {
      return;
    }
    byte[] buffer = apdu.getBuffer();
    byte ins = buffer[ISO7816.OFFSET_INS];
    short index = (short) (buffer[ISO7816.OFFSET_P1] & 0xFF);
    byte value = buffer[ISO7816.OFFSET_P2];
    if (ins == (byte) 0x02) {
      return;
    }
    if (ins != (byte) 0x20 && ins != (byte) 0x21 && ins != (byte) 0x22) {
      ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
    byte outcome = 0;
    byte result = 0;
    try {
      byte[] target = PlateformeGlobale.bGP_AID;
      if (ins == (byte) 0x20) {
        result = target[index];
      } else if (ins == (byte) 0x21) {
        target[index] = value;
      } else {
        result = (byte) target.length;
      }
    } catch (SecurityException e) {
      outcome = 0x03;
    } catch (NullPointerException e) {
      outcome = 0x05;
    } catch (ArrayIndexOutOfBoundsException e) {
      outcome = 0x06;
    } catch (RuntimeException e) {
      outcome = 0x02;
    }
    buffer[0] = outcome;
    buffer[1] = result;
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }
}
