package instdel;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

/**
 * Review 2026-12-16 H1: install() requests object deletion, so the request is
 * made while the INSTALL-time context is live. INS 01 answers 01 so a later
 * APDU boundary, where the request is serviced, can be checked.
 * Review 2026-12-17 (H1 follow-up): install() first leaves unreachable
 * persistent arrays, so servicing the request must erase records; a dropped
 * request erases nothing.
 */
public final class InstallDeletionApplet extends Applet {
  private static byte[] slot;

  public static void install(byte[] buffer, short offset, byte length) {
    // Each array is stored in a persistent static field (so it reaches flash)
    // and then replaced, leaving three unreachable records and one in use
    // until the field is cleared.
    for (short i = 0; i < 4; i++) {
      slot = new byte[64];
      slot[0] = (byte) i;
    }
    slot = null;
    // Last install-parameter byte (2026-12-19 review, owner-ID reuse): 03
    // makes no request; 04 requests and then fails the INSTALL; anything else,
    // or no parameters, requests and installs.
    byte mode = length > 0 ? buffer[(short) (offset + length - 1)] : 0;
    if (mode != 0x03 && JCSystem.isObjectDeletionSupported()) {
      JCSystem.requestObjectDeletion();
    }
    if (mode == 0x04) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    new InstallDeletionApplet().register();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    if (buffer[ISO7816.OFFSET_INS] != 0x01) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    buffer[0] = 1;
    apdu.setOutgoingAndSend((short) 0, (short) 1);
  }
}
