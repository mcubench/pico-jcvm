/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

import pico.jcvm.runtime.RuntimeBridge;

public abstract class Applet extends Object {
  protected Applet() {
  }

  public static void install(byte[] bArray, short bOffset, byte bLength)
      throws ISOException {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  public abstract void process(APDU apdu) throws ISOException;

  public boolean select() { return true; }

  public void deselect() {}

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    return null;
  }

  protected final void register() throws SystemException {
    RuntimeBridge.registerAppletUsingInstallAID(this);
  }

  protected final void register(byte[] bArray, short bOffset, byte bLength)
      throws SystemException {
    if (bLength < 5 || bLength > 16) {
      SystemException.throwIt(SystemException.ILLEGAL_VALUE);
    }
    RuntimeBridge.registerApplet(this, bArray, bOffset, bLength);
  }

  protected final boolean selectingApplet() {
    return RuntimeBridge.isAppletSelecting();
  }

  protected static boolean reSelectingApplet() {
    return RuntimeBridge.isAppletReselecting();
  }
}
