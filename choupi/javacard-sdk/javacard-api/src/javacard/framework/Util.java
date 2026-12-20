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

public class Util {
  public static final short arrayCopy(byte[] src, short srcOff, byte[] dest,
                                      short destOff, short length)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             TransactionException {
    RuntimeBridge.resetSensitiveResult();

    if (src == null || dest == null) {
      throw new NullPointerException();
    }
    if (srcOff < 0 || destOff < 0 || length < 0 ||
        srcOff + length > src.length || destOff + length > dest.length) {
      throw new ArrayIndexOutOfBoundsException();
    }

    boolean startedTransaction = JCSystem.getTransactionDepth() == 0;

    if (startedTransaction) {
      JCSystem.beginTransaction();
    }

    // Close the implicit transaction if a store or the commit throws, so the
    // caller never observes a transaction it did not start.
    boolean completed = false;
    short ret = 0;
    try {
      ret = Util.arrayCopyNonAtomic(src, srcOff, dest, destOff, length);
      // The nested non-atomic copy has its own result. Clear it until this
      // atomic operation, including commit, has completed successfully.
      RuntimeBridge.resetSensitiveResult();

      if (startedTransaction) {
        JCSystem.commitTransaction();
      }
      completed = true;
    } finally {
      if (startedTransaction && !completed &&
          JCSystem.getTransactionDepth() != 0) {
        JCSystem.abortTransaction();
      }
    }

    RuntimeBridge.setSensitiveResultShort(ret);

    return ret;
  }

  public static final short arrayCopyNonAtomic(byte[] src, short srcOff,
                                               byte[] dest, short destOff,
                                               short length)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             SystemException {
    RuntimeBridge.resetSensitiveResult();
    // Use memmove ordering when the source and destination are the same array
    // and the destination starts inside the source range. A forward copy would
    // overwrite bytes that later iterations still need to read.
    if (src == dest && destOff > srcOff &&
        destOff < (short)(srcOff + length)) {
      for (short idx = length; idx > 0; idx--) {
        dest[(short)(destOff + idx - 1)] = src[(short)(srcOff + idx - 1)];
      }
    } else {
      for (short idx = 0; idx < length; idx++) {
        dest[(short)(destOff + idx)] = src[(short)(srcOff + idx)];
      }
    }

    short result = (short)(destOff + length);
    RuntimeBridge.setSensitiveResultShort(result);
    return result;
  }

  public static final short arrayFill(byte[] bArray, short bOff, short bLen,
                                      byte bValue)
      throws ArrayIndexOutOfBoundsException, NullPointerException {
    RuntimeBridge.resetSensitiveResult();
    if (bArray == null) {
      throw new NullPointerException();
    }
    if (bOff < 0 || bLen < 0 || bOff + bLen > bArray.length) {
      throw new ArrayIndexOutOfBoundsException();
    }

    boolean startedTransaction = JCSystem.getTransactionDepth() == 0;

    if (startedTransaction) {
      JCSystem.beginTransaction();
    }

    // Close the implicit transaction if a store or the commit throws, so the
    // caller never observes a transaction it did not start.
    boolean completed = false;
    short ret = 0;
    try {
      ret = Util.arrayFillNonAtomic(bArray, bOff, bLen, bValue);
      RuntimeBridge.resetSensitiveResult();

      if (startedTransaction) {
        JCSystem.commitTransaction();
      }
      completed = true;
    } finally {
      if (startedTransaction && !completed &&
          JCSystem.getTransactionDepth() != 0) {
        JCSystem.abortTransaction();
      }
    }

    RuntimeBridge.setSensitiveResultShort(ret);

    return ret;
  }

  public static final short arrayFillNonAtomic(byte[] bArray, short bOff,
                                               short bLen, byte bValue)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             SystemException {
    RuntimeBridge.resetSensitiveResult();

    for (short idx = 0; idx < bLen; idx++) {
      bArray[(short)(bOff + idx)] = bValue;
    }

    short result = (short)(bOff + bLen);
    RuntimeBridge.setSensitiveResultShort(result);
    return result;
  }

  public static final byte arrayCompare(byte[] src, short srcOff, byte[] dest,
                                        short destOff, short length)
      throws ArrayIndexOutOfBoundsException, NullPointerException {
    RuntimeBridge.resetSensitiveResult();
    for (short idx = 0; idx < length; idx++) {
      if (src[(short)(srcOff + idx)] < dest[(short)(destOff + idx)]) {
        RuntimeBridge.setSensitiveResultShort((short)-1);
        return -1;
      } else if (src[(short)(srcOff + idx)] == dest[(short)(destOff + idx)]) {
        continue;
      } else if (src[(short)(srcOff + idx)] > dest[(short)(destOff + idx)]) {
        RuntimeBridge.setSensitiveResultShort((short)1);
        return 1;
      }
    }

    RuntimeBridge.setSensitiveResultShort((short)0);
    return 0;
  }

  public static final short makeShort(byte b1, byte b2) {
    return (short)((b1 << 8) | (b2 & 0x00FF));
  }

  public static final short getShort(byte[] bArray, short bOff)
      throws NullPointerException, ArrayIndexOutOfBoundsException {
    return (short)(((bArray[bOff]) << 8) |
                   ((bArray[(short)(bOff + 1)]) & 0x00FF));
  }

  public static final short setShort(byte[] bArray, short bOff, short sValue)
      throws TransactionException, NullPointerException,
             ArrayIndexOutOfBoundsException {
    RuntimeBridge.resetSensitiveResult();

    if (bArray == null) {
      throw new NullPointerException();
    }
    if (bOff < 0 || bOff + 2 > bArray.length) {
      throw new ArrayIndexOutOfBoundsException();
    }

    boolean startedTransaction = JCSystem.getTransactionDepth() == 0;

    if (startedTransaction) {
      JCSystem.beginTransaction();
    }

    // Close the implicit transaction if a store or the commit throws, so the
    // caller never observes a transaction it did not start.
    boolean completed = false;
    try {
      bArray[bOff] = (byte)(sValue >> 8);
      bArray[(short)(bOff + 1)] = (byte)(sValue & 0x00FF);

      if (startedTransaction) {
        JCSystem.commitTransaction();
      }
      completed = true;
    } finally {
      if (startedTransaction && !completed &&
          JCSystem.getTransactionDepth() != 0) {
        JCSystem.abortTransaction();
      }
    }

    short result = (short)(bOff + 2);
    RuntimeBridge.setSensitiveResultShort(result);
    return result;
  }
}
