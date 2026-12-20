/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.tlv;

import javacard.framework.JCSystem;
import javacard.framework.Util;

public class PrimitiveBERTLV extends BERTLV {
  public PrimitiveBERTLV(short numValueBytes) {}

  public short init(byte[] bArray, short bOff, short bLen) throws TLVException {
    return 0;
  }

  public short init(PrimitiveBERTag tag, byte[] vArray, short vOff, short vLen)
      throws TLVException {
    return 0;
  }

  private void sharedValueInit(byte[] vArray, short vOff, short vLen) {
  }

  public short appendValue(byte[] vArray, short vOff, short vLen)
      throws TLVException {
    return 0;
  }

  public short replaceValue(byte[] vArray, short vOff, short vLen)
      throws TLVException {
    return 0;
  }

  private short setValue(byte[] vArray, short vOff, short vLen,
                         byte replaceOrAppend) throws TLVException {
    return 0;
  }

  public short getValue(byte[] tlvValue, short tOff) throws TLVException {
    return 0;
  }

  public static short getValueOffset(byte[] berTLVArray, short bTLVOff)
      throws TLVException {
    return 0;
  }

  public static short toBytes(byte[] berTagArray, short berTagOff,
                              byte[] valueArray, short vOff, short vLen,
                              byte[] outBuf, short bOff) {
    return 0;
  }

  public static short appendValue(byte[] berTLVArray, short bTLVOff,
                                  byte[] vArray, short vOff, short vLen)
      throws TLVException {
    return 0;
  }
}
