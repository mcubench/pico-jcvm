package sio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ClientApplet extends Applet {
  private static final byte[] SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  private byte[] privateValue;

  private ClientApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ClientApplet();
  }

  private void globalCase(byte instruction, Probe probe, APDU apdu,
                          byte[] buffer) {
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
    byte[] out = (byte[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_BYTE, (short) 20);
    privateValue = new byte[] {(byte) 0x5C};
    try {
      Registry.globalPut(global, privateValue);
      out[16] = Registry.globalGet(global) == privateValue
          ? (byte) 0xA0 : (byte) 0x10;
    } catch (SecurityException denied) {
      out[16] = 0x01;
    } catch (RuntimeException other) {
      out[16] = 0x04;
    }
    try {
      if (instruction == 0x78) probe.readGlobal(global, out);
      else probe.collisionGlobal(global, out);
    } catch (SecurityException uncaught) {
      out[0] = (byte) 0xE1;
    } catch (RuntimeException uncaught) {
      out[0] = (byte) 0xE4;
    }
    try {
      out[17] = privateValue[0];
      out[18] = (byte) privateValue.length;
    } catch (SecurityException denied) {
      out[17] = (byte) 0xE1;
    } catch (RuntimeException other) {
      out[17] = (byte) 0xE4;
    }
    try {
      out[19] = Registry.globalGet(global) == privateValue
          ? (byte) 0xA0 : (byte) 0x10;
    } catch (SecurityException denied) {
      out[19] = 0x01;
    } catch (RuntimeException other) {
      out[19] = 0x04;
    }
    global[0] = null;
    Util.arrayCopy(out, (short) 0, buffer, (short) 0, (short) out.length);
    apdu.setOutgoingAndSend((short) 0, (short) out.length);
  }

  private void stateCase(byte instruction, Probe probe, APDU apdu,
                         byte[] buffer) {
    byte[] out = (byte[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_BYTE, (short) 4);
    if (instruction == 0x74) probe.prepareSecurityState();
    if (instruction == 0x72) probe.gcAndSecurityState(out);
    else probe.securityState(out);
    Util.arrayCopy(out, (short) 0, buffer, (short) 0, (short) out.length);
    apdu.setOutgoingAndSend((short) 0, (short) out.length);
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte instruction = buffer[1];
    AID server = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                    (byte) SERVICE_AID.length);
    Shareable shareable = JCSystem.getAppletShareableInterfaceObject(server,
                                                                     (byte) 0x5A);
    Probe probe = (Probe) shareable;
    if (probe == null) return;
    if (instruction == 0x78 || instruction == 0x79) {
      globalCase(instruction, probe, apdu, buffer);
      return;
    }
    if (instruction == 0x70 || instruction == 0x72 || instruction == 0x74) {
      stateCase(instruction, probe, apdu, buffer);
      return;
    }
    short result;
    if (instruction == 0x1A) {
      result = probe.inspectPrivateArray(new byte[] {(byte) 0x5C});
    } else {
      result = probe.validControl();
    }
    buffer[0] = (byte) (result >> 8);
    buffer[1] = (byte) result;
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }
}
