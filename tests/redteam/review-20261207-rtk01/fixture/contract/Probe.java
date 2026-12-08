package sio.contract;

import javacard.framework.Shareable;

public interface Probe extends Shareable {
  void readGlobal(Object[] shared, byte[] out);
  void collisionGlobal(Object[] shared, byte[] out);
  short inspectPrivateArray(byte[] value);
  short validControl();
}
