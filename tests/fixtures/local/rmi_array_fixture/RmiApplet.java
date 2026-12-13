package rmi.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.TransactionException;
import javacard.framework.service.BasicService;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;
import javacard.framework.service.ServiceException;
import javacardx.security.SensitiveResult;
import javacardx.framework.util.UtilException;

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
      byte p1 = headers.getP1(apdu);
      byte p2 = headers.getP2(apdu);
      if (headers.receiveInData(apdu) != 1 ||
          apdu.getCurrentState() != APDU.STATE_FULL_INCOMING ||
          headers.receiveInData(apdu) != 1) {
        ISOException.throwIt((short)0x6F03);
      }
      if (headers.getP1(apdu) == p1 && headers.getP2(apdu) == p2) {
        checks |= 32;
      }
      try {
        headers.getP1(null);
        ISOException.throwIt((short)0x6F01);
      } catch (NullPointerException expected) {
      }
      try {
        headers.getP2(null);
        ISOException.throwIt((short)0x6F02);
      } catch (NullPointerException expected) {
      }
      apdu.setOutgoing();
      try {
        headers.receiveInData(apdu);
        ISOException.throwIt((short)0x6F04);
      } catch (ServiceException expected) {
        if (expected.getReason() != ServiceException.CANNOT_ACCESS_IN_COMMAND)
          ISOException.throwIt((short)0x6F05);
      }
      if (headers.isProcessed(apdu)) {
        checks |= 8;
      }
      try {
        headers.isProcessed(null);
      } catch (NullPointerException expected) {
        checks |= 16;
      }
      try {
        headers.getP1(apdu);
      } catch (ServiceException expected) {
        if (expected.getReason() == ServiceException.CANNOT_ACCESS_IN_COMMAND) checks |= 64;
      }
      try {
        headers.getP2(apdu);
      } catch (ServiceException expected) {
        if (expected.getReason() == ServiceException.CANNOT_ACCESS_IN_COMMAND) checks |= 128;
      }
      buffer[2] = p1;
      buffer[3] = p2;
      buffer[4] = checks;
      apdu.setOutgoingLength((short)5);
      apdu.sendBytes((short)0, (short)5);
      return;
    }
    if (buffer[0] == (byte)0x80 && buffer[1] == (byte)0x7B) {
      checkResponseAccessors(apdu, buffer);
      return;
    }
    if (buffer[0] == (byte)0x80 && buffer[1] == (byte)0x7C) {
      TransactionException transaction = new TransactionException((short)0x1234);
      ServiceException service = new ServiceException((short)0xFEDC);
      if (transaction.getReason() != (short)0x1234 ||
          service.getReason() != (short)0xFEDC) {
        ISOException.throwIt((short)0x6F01);
      }
      return;
    }
    if (buffer[0] == (byte)0x80 && buffer[1] == (byte)0x7D) {
      UtilException util = new UtilException((short)0xFEDC);
      if (util.getReason() != (short)0xFEDC) {
        ISOException.throwIt((short)0x6F01);
      }
      return;
    }
    dispatcher.process(apdu);
  }

  private static void checkResponseAccessors(APDU apdu, byte[] buffer) {
    BasicService service = new BasicService();
    service.setOutputLength(apdu, (short)254);
    if (buffer[4] != (byte)254)
      ISOException.throwIt((short)0x6F1C);
    try {
      service.getOutputLength(apdu);
      ISOException.throwIt((short)0x6F11);
    } catch (ServiceException expected) {
      if (expected.getReason() != ServiceException.CANNOT_ACCESS_OUT_COMMAND)
        ISOException.throwIt((short)0x6F12);
    }
    try {
      service.setOutputLength(apdu, (short)(buffer.length - 4));
      ISOException.throwIt((short)0x6F13);
    } catch (ServiceException expected) {
      if (expected.getReason() != ServiceException.ILLEGAL_PARAM)
        ISOException.throwIt((short)0x6F14);
    }
    try {
      service.setOutputLength(null, (short)-1);
      ISOException.throwIt((short)0x6F15);
    } catch (ServiceException expected) {
      if (expected.getReason() != ServiceException.ILLEGAL_PARAM)
        ISOException.throwIt((short)0x6F16);
    }
    try {
      service.setOutputLength(null, (short)0);
      ISOException.throwIt((short)0x6F17);
    } catch (NullPointerException expected) {
    }
    try {
      service.getStatusWord(null);
      ISOException.throwIt((short)0x6F18);
    } catch (ServiceException expected) {
      if (expected.getReason() != ServiceException.CANNOT_ACCESS_OUT_COMMAND)
        ISOException.throwIt((short)0x6F19);
    }
    try {
      service.setProcessed(null);
      ISOException.throwIt((short)0x6F1A);
    } catch (ServiceException expected) {
      if (expected.getReason() != ServiceException.CANNOT_ACCESS_OUT_COMMAND)
        ISOException.throwIt((short)0x6F1B);
    }
    try {
      service.setStatusWord(null, (short)0x9000);
      ISOException.throwIt((short)0x6F1D);
    } catch (NullPointerException expected) {
    }
    service.setStatusWord(apdu, (short)0xA55A);
    SensitiveResult.assertEquals((short)4);
    service.setProcessed(apdu);
    service.setProcessed(apdu);
    short length = service.getOutputLength(apdu);
    short status = service.getStatusWord(apdu);
    buffer[0] = (byte)(length >> 8);
    buffer[1] = (byte)length;
    buffer[2] = (byte)(status >> 8);
    buffer[3] = (byte)status;
    apdu.setOutgoingLength((short)4);
    apdu.sendBytes((short)0, (short)4);
  }
}
