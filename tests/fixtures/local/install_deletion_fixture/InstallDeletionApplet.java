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
 */
public final class InstallDeletionApplet extends Applet {
  public static void install(byte[] buffer, short offset, byte length) {
    if (JCSystem.isObjectDeletionSupported()) JCSystem.requestObjectDeletion();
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
