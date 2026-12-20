/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.util.intx;

import pico.jcvm.runtime.RuntimeBridge;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;

public final class JCint {
  public static final int makeInt(byte b1, byte b2, byte b3, byte b4) {
    return (int)((b1 << 24) | ((b2 << 16) & 0xFF0000) | ((b3 << 8) & 0xFF00) |
                 (b4 & 0xFF));
  }

  public static final int makeInt(short s1, short s2) {
    return (int)((s1 << 16) | (s2 & 0x0FFFF));
  }

  public static final int getInt(byte[] bArray, short bOff)
      throws NullPointerException, ArrayIndexOutOfBoundsException {
    return JCint.makeInt(bArray[bOff], bArray[(short)(bOff + 1)],
                         bArray[(short)(bOff + 2)], bArray[(short)(bOff + 3)]);
  }

  public static final short setInt(byte[] bArray, short bOff, int iValue)
      throws TransactionException, NullPointerException,
             ArrayIndexOutOfBoundsException {
    boolean inTransaction = false;

    if (JCSystem.getTransactionDepth() == 0) {
      inTransaction = true;
    }

    if (!inTransaction) {
      JCSystem.beginTransaction();
    }

    bArray[bOff] = (byte)((iValue >> 24) & 0x00FF);
    bArray[bOff + 1] = (byte)((iValue >> 16) & 0x00FF);
    bArray[bOff + 2] = (byte)((iValue >> 8) & 0x00FF);
    bArray[bOff + 3] = (byte)(iValue & 0x00FF);

    if (!inTransaction) {
      JCSystem.commitTransaction();
    }

    return (short)(bOff + 4);
  }

  public static int[] makeTransientIntArray(short length, byte event)
      throws NegativeArraySizeException, SystemException {
    return RuntimeBridge.makeTransientIntArray(length, event);
  }
}
