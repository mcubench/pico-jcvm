package sio.contract;

import javacard.framework.Shareable;

/** RV-20261106-02: lets the service call the sibling client applet back. */
public interface Echo extends Shareable {
  short bounce(short depth);
}
