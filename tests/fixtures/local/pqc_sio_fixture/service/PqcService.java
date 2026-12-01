package pqcsio.service;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacardx.security.pqc.PQCKeyFactory;
import javacard.security.Key;
import pqcsio.contract.PqcProbe;

/**
 * FW-25: owns an ML-KEM-512 private key with memory type TRANSIENT_DESELECT
 * (attributes 0x8002), created while installing. A client calls it over SIO
 * while the client is selected; any use of the key must be refused.
 */
public final class PqcService extends Applet implements PqcProbe {
  private static final short ML_KEM_512 = (short) 0x0501;
  private static final short PRIVATE_TRANSIENT_DESELECT = (short) 0x8002;
  private final Key deselectKey;

  private PqcService() {
    deselectKey = PQCKeyFactory.buildKey(ML_KEM_512, PRIVATE_TRANSIENT_DESELECT);
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new PqcService();
  }

  public Shareable getShareableInterfaceObject(AID client, byte parameter) {
    return this;
  }

  public short usePqcDeselectKey() {
    try {
      deselectKey.isInitialized();
      return (short) 0x7500;
    } catch (SecurityException expected) {
      return (short) 0x7501;
    }
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
  }
}
