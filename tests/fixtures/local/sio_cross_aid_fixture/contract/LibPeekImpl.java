package sio.contract;

/** Implemented by the library, so the SIO target runs in a library frame
 *  while the active applet is the server that created the instance. */
public final class LibPeekImpl implements LibPeek {
  public short peek(byte[] value) {
    return value[0];
  }

  public void stash(byte[] value) {
    Registry.put(value);
  }
}
