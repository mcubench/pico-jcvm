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

public final class ConstructedBERTLV extends BERTLV {
  public ConstructedBERTLV(short numTLVs) {}

  public short init(byte[] bArray, short bOff, short bLen) throws TLVException {
    return 0;
  }

  public short init(ConstructedBERTag tag, BERTLV aTLV) throws TLVException {
    return 0;
  }

  public short init(ConstructedBERTag tag, byte[] vArray, short vOff,
                    short vLen) throws TLVException {
    return 0;
  }

  public short append(BERTLV aTLV) throws TLVException {
    return 0;
  }

  public short delete(BERTLV aTLV, short occurrenceNum)throws TLVException {
    return 0;
  }

  public BERTLV find(BERTag tag) {
    return null;
  }

  public BERTLV findNext(BERTag tag, BERTLV aTLV, short occurrenceNum) {
    return null;
  }

  public static short append(byte[] berTLVInArray, short bTLVInOff,
                             byte[] berTLVOutArray, short bTLVOutOff)
      throws TLVException {
    return 0;
  }

  public static short find(byte[] berTLVArray, short bTLVOff,
                           byte[] berTagArray, short bTagOff)
      throws TLVException {
    return 0;
  }

  public static short findNext(byte[] berTLVArray, short bTLVOff,
                               short startOffset, byte[] berTagArray,
                               short bTagOff) throws TLVException {
    return 0;
  }

  private static short findInternal(byte[] berTLVArray, short bTLVOff,
                                    short startOffset, byte[] berTagArray,
                                    short bTagOff, short calledFromMethod)
      throws TLVException {
    return 0;
  }
}
