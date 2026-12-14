package sio.contract;

import javacard.framework.Shareable;

/** RTK3-G01 A-1/A-2/A-4: a Shareable whose methods run in the library frame. */
public interface LibPeek extends Shareable {
  short peek(byte[] value);
  void stash(byte[] value);
}
