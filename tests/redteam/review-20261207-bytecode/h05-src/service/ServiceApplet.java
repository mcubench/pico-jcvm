package service;
import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Shareable;
import contract.Probe;
public final class ServiceApplet extends Applet implements Probe {
  private static final byte[] CLIENT_AID = {
    (byte)0xA0,0,0,1,0x55,0,0,3,1
  };
  private byte[] secret = { (byte)0x5C };
  private ServiceApplet() { register(); }
  public static void install(byte[] b, short o, byte l) { new ServiceApplet(); }
  public Shareable getShareableInterfaceObject(AID client, byte parameter) {
    return parameter == 0x5A && client != null &&
        client.equals(CLIENT_AID, (short)0, (byte)CLIENT_AID.length) ? this : null;
  }
  public short shortResult() { return (short)0x1234; }
  public byte[] referenceResult() { return APDU.getCurrentAPDUBuffer(); }
  public void process(APDU apdu) {}
}
