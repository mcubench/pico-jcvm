/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.math;

import javacard.framework.Util;

public final class BigNumber {
  public static final byte FORMAT_BCD = (byte)1;

  public static final byte FORMAT_HEX = (byte)2;

  byte[] value;

  byte[] maxValue;

  protected static final byte MAX_BYTES_VALUE = (byte)8;

  public BigNumber(short maxBytes) {
    this.value = new byte[maxBytes];
    this.maxValue = new byte[maxBytes];

    Util.arrayFillNonAtomic(maxValue, (byte)0, maxBytes, (byte)0xFF);
  }

  public void setMaximum(byte[] maxValue, short bOff, short bLen,
                         byte arrayFormat) {
    switch (arrayFormat) {
    case BigNumber.FORMAT_BCD:
      break;
    case BigNumber.FORMAT_HEX:
      Util.arrayCopyNonAtomic(maxValue, bOff, this.maxValue, (short)0, bLen);
      break;
    }
  }

  public static short getMaxBytesSupported() { return MAX_BYTES_VALUE; }

  public void init(byte[] bArray, short bOff, short bLen, byte arrayFormat)
      throws NullPointerException, ArrayIndexOutOfBoundsException,
             ArithmeticException {
    switch (arrayFormat) {
    case BigNumber.FORMAT_BCD:
      break;
    case BigNumber.FORMAT_HEX:
      Util.arrayCopyNonAtomic(bArray, bOff, this.maxValue, (short)0, bLen);
      break;
    }
  }

  public void add(byte[] bArray, short bOff, short bLen, byte arrayFormat)
      throws NullPointerException, ArrayIndexOutOfBoundsException,
             ArithmeticException {
  }

  public void subtract(byte[] bArray, short bOff, short bLen, byte arrayFormat)
      throws ArithmeticException {
  }

  public void multiply(byte[] bArray, short bOff, short bLen, byte arrayFormat)
      throws ArithmeticException {
  }

  public byte compareTo(BigNumber operand) {
    return -1;
  }

  public byte compareTo(byte[] bArray, short bOff, short bLen,
                        byte arrayFormat) {
    return -1;
  }

  public void toBytes(byte[] outBuf, short bOff, short numBytes,
                      byte arrayFormat)
      throws ArrayIndexOutOfBoundsException, NullPointerException {
  }

  public short getByteLength(byte arrayFormat) {
    return -1;
  }

  public void reset() {
  }
}
