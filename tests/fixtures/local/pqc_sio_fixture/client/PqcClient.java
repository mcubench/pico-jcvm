package pqcsio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import pqcsio.contract.PqcProbe;

/** FW-25: calls the PQC service over SIO while this client is selected. */
public final class PqcClient extends Applet {
  private static final byte[] SERVICE_AID = {
      (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x05, 0x02, 0x01};

  public static void install(byte[] buffer, short offset, byte length) {
    new PqcClient().register();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    if (buffer[ISO7816.OFFSET_INS] != 0x10) {
      ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
    AID service = JCSystem.lookupAID(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length);
    PqcProbe probe = (PqcProbe) JCSystem.getAppletShareableInterfaceObject(service, (byte) 0);
    Util.setShort(buffer, (short) 0, probe.usePqcDeselectKey());
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }
}
