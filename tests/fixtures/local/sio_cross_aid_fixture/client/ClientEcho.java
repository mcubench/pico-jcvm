package sio.client;

import sio.contract.Echo;

/** RV-20261106-02: the sibling's shareable object, kept apart from the applet
 *  so the applet itself stays a non-Shareable object for the array-store check. */
public final class ClientEcho implements Echo {
  public short bounce(short depth) {
    return (short) 0x6F53;
  }
}
