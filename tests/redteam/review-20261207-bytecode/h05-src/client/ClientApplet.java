package client;
import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import contract.Probe;
public final class ClientApplet extends Applet {
  private static final byte[] SERVICE_AID = {
    (byte)0xA0,0,0,1,0x55,0,0,2,1
  };
  private ClientApplet() { register(); }
  public static void install(byte[] b, short o, byte l) { new ClientApplet(); }
  private short directRead(byte[] value) {
    return value == null ? (short)0x1111 : (short)(value[0] & 0xFF);
  }
  private short nativeRead(byte[] value) {
    if (value == null) return (short)0x1112;
    byte[] destination = new byte[1];
    Util.arrayCopy(value, (short)0, destination, (short)0, (short)1);
    return (short)(0x100 | (destination[0] & 0xFF));
  }
  private short shortNormal(Probe probe) { return probe.shortResult(); }
  private short directShortMismatch(Probe probe) { return 0x2222; }
  private short nativeShortMismatch(Probe probe) { return 0x2223; }
  private short normalShort(Probe probe) { return probe.shortResult(); }
  private short directReference(Probe probe) { return directRead(probe.referenceResult()); }
  private short nativeReference(Probe probe) { return nativeRead(probe.referenceResult()); }
  private short directReferenceMismatch(Probe probe) { return directRead(probe.referenceResult()); }
  private short referenceOnly(Probe probe) { probe.referenceResult(); return (short)0x1235; }
  private short referenceNonNull(Probe probe) { return probe.referenceResult() != null ? (short)0x1236 : (short)0x1237; }
  private short referenceOnlyShortMismatch(Probe probe) { probe.shortResult(); return (short)0x1238; }
  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte ins = buffer[ISO7816.OFFSET_INS];
    AID server = JCSystem.lookupAID(SERVICE_AID, (short)0, (byte)SERVICE_AID.length);
    Shareable raw = JCSystem.getAppletShareableInterfaceObject(server, (byte)0x5A);
    if (!(raw instanceof Probe)) { buffer[0] = 1; apdu.setOutgoingAndSend((short)0, (short)1); return; }
    Probe probe = (Probe)raw;
    short outcome = 0;
    short value = 0;
    try {
      if (ins == 0x50) value = directShortMismatch(probe);
      else if (ins == 0x51) value = nativeShortMismatch(probe);
      else if (ins == 0x52) value = directReference(probe);
      else if (ins == 0x53) value = nativeReference(probe);
      else if (ins == 0x54) value = directReferenceMismatch(probe);
      else if (ins == 0x55) value = normalShort(probe);
      else if (ins == 0x56) value = referenceOnly(probe);
      else if (ins == 0x57) value = referenceNonNull(probe);
      else if (ins == 0x58) value = referenceOnlyShortMismatch(probe);
      else { buffer[0] = 4; apdu.setOutgoingAndSend((short)0, (short)1); return; }
    } catch (SecurityException e) { outcome = 3;
    } catch (RuntimeException e) { outcome = 2; }
    buffer[0] = (byte)outcome;
    buffer[1] = (byte)(value >> 8);
    buffer[2] = (byte)value;
    apdu.setOutgoingAndSend((short)0, (short)3);
  }
}
