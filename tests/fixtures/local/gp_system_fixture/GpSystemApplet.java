package gpsystem.fixture;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import org.globalplatform.GPSystem;

/**
 * INV-03 Phase 8: records what each org.globalplatform.GPSystem method does
 * when an applet calls it. INS selects the call; the response is
 * [kind, value]: kind 0 = returned value (null as 0, non-null as 1),
 * 1 = NullPointerException, 2 = SecurityException, 3 = ClassCastException,
 * 4 = other exception. lockCard, terminateCard and setCardContentState
 * (0x19-0x1B) are refused before any state change: no card registry is
 * offered (INV03-GP-API-20261220).
 */
public final class GpSystemApplet extends Applet {
  private GpSystemApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new GpSystemApplet();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte kind = 0;
    byte value = 0;
    try {
      switch (buffer[1]) {
        case 0x10:
          value = GPSystem.getCardState();
          break;
        case 0x11:
          value = GPSystem.getCardContentState();
          break;
        case 0x12:
          value = GPSystem.getCVM(GPSystem.CVM_GLOBAL_PIN) == null ? 0 : (byte)1;
          break;
        case 0x13:
          value = GPSystem.getSecureChannel() == null ? 0 : (byte)1;
          break;
        case 0x14:
          value = GPSystem.setATRHistBytes(buffer, (short)0, (byte)1) ? (byte)1 : 0;
          break;
        case 0x15: {
          AID own = JCSystem.getAID();
          value = GPSystem.getRegistryEntry(own) == null ? 0 : (byte)1;
          break;
        }
        case 0x16:
          value = GPSystem.getRegistryEntry(null) == null ? 0 : (byte)1;
          break;
        case 0x17:
          value = GPSystem.getService(null, (short)0x8080) == null ? 0 : (byte)1;
          break;
        case 0x18:
          value = GPSystem.setATRHistBytes(null, (short)0, (byte)0) ? (byte)1 : 0;
          break;
        case 0x19:
          value = GPSystem.lockCard() ? (byte)1 : 0;
          break;
        case 0x1A:
          value = GPSystem.terminateCard() ? (byte)1 : 0;
          break;
        case 0x1B:
          value = GPSystem.setCardContentState((byte)0x0F) ? (byte)1 : 0;
          break;
        default:
          ISOException.throwIt((short)0x6D00);
      }
    } catch (NullPointerException e) {
      kind = 1;
    } catch (SecurityException e) {
      kind = 2;
    } catch (ClassCastException e) {
      kind = 3;
    } catch (ISOException e) {
      throw e;
    } catch (Exception e) {
      kind = 4;
    }
    buffer[0] = kind;
    buffer[1] = value;
    apdu.setOutgoingAndSend((short)0, (short)2);
  }
}
