package capdiff.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;

interface ProbeService extends Shareable {
  void probe(short value, byte[] out);
}

class AccessBase {
  private short privateValue = 0x1111;
  protected short protectedValue = 0x2222;
  public short publicValue = 0x3333;
  short packageValue = 0x4444;

  AccessBase() {
  }

  public void marker(byte[] out) {
    Util.setShort(out, (short) 0, (short) 0x0101);
  }

  private void readPrivate(byte[] out, short offset) {
    Util.setShort(out, offset, privateValue);
  }

  final void accessValues(byte[] out, short offset) {
    readPrivate(out, offset);
    Util.setShort(out, (short) (offset + 2), protectedValue);
    Util.setShort(out, (short) (offset + 4), publicValue);
    Util.setShort(out, (short) (offset + 6), packageValue);
  }
}

final class StaticState {
  static short FIRST = 0x1234;
  static short SECOND = 0x5678;
  static byte[] VALUES = {0x11, 0x22, 0x33};

  private StaticState() {
  }
}

final class ServiceImpl extends AccessBase implements ProbeService {
  private short receiverSecret = 0x005A;
  private byte unused;

  ServiceImpl() {
  }

  public void marker(byte[] out) {
    Util.setShort(out, (short) 0, (short) 0x0202);
  }

  public void probe(short value, byte[] out) {
    Util.setShort(out, (short) 0, (short) (value + 2));
  }

  private void privateReceiver(ServiceImpl receiver, byte[] out) {
    Util.setShort(out, (short) 0, receiver == this ? receiver.receiverSecret : (short) -1);
  }

  void receiverProbe(byte[] out) {
    privateReceiver(this, out);
  }

  void combine(short value, byte[] out, short offset) {
    Util.setShort(out, offset, (short) (value + 0x0103));
  }

  void combine(short left, short right, byte[] out, short offset) {
    Util.setShort(out, offset, (short) (left + right));
  }

  void emptyBody() {
  }
}

public final class DiffApplet extends Applet {
  private ServiceImpl service;

  private DiffApplet() {
    service = new ServiceImpl();
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new DiffApplet();
  }

  private void exceptionProbe(byte[] out) {
    byte caught = 0;
    byte finalized = 0;
    byte[] small = new byte[1];
    try {
      small[1] = 1;
    } catch (ArrayIndexOutOfBoundsException exception) {
      caught = 0x63;
    } finally {
      finalized = 0x46;
    }
    putShort(out, (short) 0, (short) ((short) (caught << 8) | (short) (finalized & 0xFF)));
  }

  private static void putShort(byte[] buffer, short offset, short value) {
    buffer[offset] = (byte) (value >> 8);
    buffer[(short) (offset + 1)] = (byte) value;
  }

  private void typeProbe(APDU apdu, byte[] buffer) {
    short count = 0;
    if (service instanceof ServiceImpl) {
      buffer[count++] = 0x7F;
    } else {
      buffer[count++] = 0;
    }
    short[] primitives = new short[3];
    buffer[count++] = (byte) primitives.length;
    ServiceImpl[] references = new ServiceImpl[2];
    references[0] = service;
    buffer[count++] = (byte) references.length;
    buffer[count++] = references[0] == service ? (byte) 1 : (byte) 0;
    apdu.setOutgoingAndSend((short) 0, count);
  }

  public void process(APDU apdu) {
    if (selectingApplet()) {
      return;
    }
    byte[] buffer = apdu.getBuffer();
    byte instruction = buffer[ISO7816.OFFSET_INS];
    short length = 0;
    switch (instruction) {
      case 0x10:
        service.receiverProbe(buffer);
        length = 2;
        break;
      case 0x11:
        typeProbe(apdu, buffer);
        return;
      case 0x12:
        service.accessValues(buffer, (short) 0);
        length = 8;
        break;
      case 0x13:
        putShort(buffer, (short) 0, StaticState.FIRST);
        putShort(buffer, (short) 2, StaticState.SECOND);
        buffer[4] = StaticState.VALUES[0];
        buffer[5] = StaticState.VALUES[1];
        buffer[6] = StaticState.VALUES[2];
        length = 7;
        break;
      case 0x14:
        service.combine((short) 2, buffer, (short) 0);
        service.combine((short) 2, (short) 3, buffer, (short) 2);
        length = 4;
        break;
      case 0x15:
        AccessBase base = service;
        base.marker(buffer);
        service.emptyBody();
        buffer[2] = 0x33;
        length = 3;
        break;
      case 0x16:
        exceptionProbe(buffer);
        length = 2;
        break;
      case 0x17:
        ProbeService reference = service;
        reference.probe((short) 7, buffer);
        Shareable shared = service;
        buffer[2] = shared == reference ? (byte) 1 : (byte) 0;
        length = 3;
        break;
      case 0x18:
        buffer[0] = (byte) 0xA5;
        buffer[1] = 0x5A;
        length = 2;
        break;
      case 0x1A:
        StaticState.VALUES[0] = buffer[ISO7816.OFFSET_P2];
        buffer[0] = StaticState.VALUES[0];
        length = 1;
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        return;
    }
    apdu.setOutgoingAndSend((short) 0, length);
  }
}
