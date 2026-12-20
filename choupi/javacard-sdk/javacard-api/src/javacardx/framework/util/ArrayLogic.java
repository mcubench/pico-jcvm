/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.util;

import pico.jcvm.runtime.RuntimeBridge;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;

public final class ArrayLogic {
  public static final short copyPrimitiveArrayRangeAtomic(Object src, short srcOff,
                                            short srcLen, Object dest,
                                            short destOff)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             TransactionException, UtilException {
    return RuntimeBridge.copyPrimitiveArrayRangeAtomic(src, srcOff, srcLen, dest,
                                                destOff);
  }

  public static final short copyPrimitiveArrayRangeNonAtomic(Object src, short srcOff,
                                                     short srcLen, Object dest,
                                                     short destOff)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             UtilException, SystemException {
    return RuntimeBridge.copyPrimitiveArrayRangeNonAtomic(src, srcOff, srcLen,
                                                         dest, destOff);
  }

  public static final short arrayFillGeneric(Object theArray, short off,
                                             short len, Object valArray,
                                             short valOff)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             UtilException, TransactionException {
    return RuntimeBridge.arrayFillGeneric(theArray, off, len, valArray,
                                                 valOff);
  }

  public static final short
  arrayFillGenericNonAtomic(Object theArray, short off, short len,
                            Object valArray, short valOff)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             UtilException, SystemException {
    return RuntimeBridge.arrayFillGenericNonAtomic(theArray, off, len,
                                                          valArray, valOff);
  }

  public static final byte arrayCompareGeneric(Object src, short srcOff,
                                               Object dest, short destOff,
                                               short length)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             UtilException {
    return RuntimeBridge.arrayCompareGeneric(src, srcOff, dest, destOff,
                                                    length);
  }

  public static final short arrayFindGeneric(Object theArray, short off,
                                             byte[] valArray, short valOff)
      throws ArrayIndexOutOfBoundsException, NullPointerException,
             UtilException {
    return RuntimeBridge.arrayFindGeneric(theArray, off, valArray,
                                                 valOff);
  }
}
