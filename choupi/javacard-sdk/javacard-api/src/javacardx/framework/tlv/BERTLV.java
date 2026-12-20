/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.tlv;

import javacard.framework.Util;

public abstract class BERTLV {
  protected BERTLV() {}

  public abstract short init(byte[] bArray, short bOff, short bLen)
      throws TLVException;

  public static BERTLV getInstance(byte[] bArray, short bOff, short bLen)
      throws TLVException {
    return null;
  }

  public short toBytes(byte[] outBuf, short bOff) {
    return 0;
  }

  public BERTag getTag() throws TLVException {
    return null;
  }

  public short getLength() throws TLVException {
    return 0;
  }

  public short size() {
    return 0;
  }

  public static boolean verifyFormat(byte[] berTlvArray, short bOff,
                                     short bLen) {
    return false;
  }

  static short verifyFormatInternal(byte[] berTlvArray, short bOff,
                                    short bLen) {
    return 0;
  }

  public static short getTag(byte[] berTLVArray, short bTLVOff,
                             byte[] berTagArray, short bTagOff)
      throws TLVException {
    return 0;
  }

  public static short getLength(byte[] berTLVArray, short bOff)
      throws TLVException {
    return 0;
  }
}
