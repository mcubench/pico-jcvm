package sio.client;

import javacard.framework.AID;
import javacard.framework.JCSystem;
import javacard.security.CryptoException;
import javacard.framework.Shareable;
import sio.contract.Echo;

/** RV-20261106-02: the sibling's shareable object, kept apart from the applet
 *  so the applet itself stays a non-Shareable object for the array-store check. */
public final class ClientEcho implements Echo {
  public short bounce(short depth) {
    if (depth == 0x7D) CryptoException.throwIt((short) 0x4321);
    if (depth == 0x7E) {
      // Same-package sibling call: report which instance the callee runs as.
      AID running = JCSystem.getAID();
      if (running == null) return (short) 0x6C07;
      byte[] bytes = new byte[16];
      running.getBytes(bytes, (short) 0);
      return (short) (0x6C00 | (bytes[8] & 0x0F));
    }
    return (short) 0x6F53;
  }

  public short bounceCaught(short depth) {
    return 0;
  }

  public int bounceInt(short depth) {
    return 0x12345678;
  }

  public Shareable bounceRef(short depth) {
    return this;
  }
}
