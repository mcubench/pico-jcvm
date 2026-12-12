package rmi.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.service.BasicService;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class RmiApplet extends Applet {
  private final Dispatcher dispatcher;

  private RmiApplet() {
    RMIService service = new RMIService(new CounterImpl());
    dispatcher = new Dispatcher((short)1);
    dispatcher.addService(service, Dispatcher.PROCESS_COMMAND);
    register();
  }

  public static void install(byte[] buffer, short offset, byte length)
      throws ISOException {
    new RmiApplet();
  }

  public void process(APDU apdu) throws ISOException {
    byte[] buffer = apdu.getBuffer();
    if (buffer[0] == (byte)0x80 && buffer[1] == (byte)0x7A) {
      BasicService headers = new BasicService();
      buffer[0] = headers.getCLA(apdu);
      buffer[1] = headers.getINS(apdu);
      byte checks = 0;
      try {
        headers.getCLA(null);
      } catch (NullPointerException expected) {
        checks |= 1;
      }
      try {
        headers.getINS(null);
      } catch (NullPointerException expected) {
        checks |= 2;
      }
      if (!headers.isProcessed(apdu)) {
        checks |= 4;
      }
      apdu.setOutgoing();
      if (headers.isProcessed(apdu)) {
        checks |= 8;
      }
      try {
        headers.isProcessed(null);
      } catch (NullPointerException expected) {
        checks |= 16;
      }
      buffer[2] = checks;
      apdu.setOutgoingLength((short)3);
      apdu.sendBytes((short)0, (short)3);
      return;
    }
    dispatcher.process(apdu);
  }
}
