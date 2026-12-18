package sio.contract;

import javacard.framework.Shareable;

/** RV-20261106-02: lets the service call the sibling client applet back. */
public interface Echo extends Shareable {
  short bounce(short depth);

  /** F-01: a callback that throws; the service catches it and reports. */
  short bounceCaught(short depth);

  /** F-01: int return across a nested callback. */
  int bounceInt(short depth);

  /** F-01: reference return across a nested callback. */
  Shareable bounceRef(short depth);
}
