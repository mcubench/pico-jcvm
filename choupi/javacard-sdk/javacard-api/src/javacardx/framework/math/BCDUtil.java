/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.math;

public final class BCDUtil {
  public BCDUtil() {}

  public static short getMaxBytesSupported() {
    return BigNumber.MAX_BYTES_VALUE;
  }

  public static short convertToHex(byte[] bcdArray, short bOff, short bLen,
                                   byte[] hexArray, short outOff) {
    for (short idx = 0, idx_hex = 0; idx < bLen; idx += 2, idx_hex++) {
      byte value = (byte)((bcdArray[(short)(idx + bOff)] << 8) |
                          (bcdArray[(short)(idx + bOff + 1)] & 0x0F));
      hexArray[(short)(idx_hex + outOff)] = value;
    }

    return (short)hexArray.length;
  }

  public static short convertToBCD(byte[] hexArray, short bOff, short bLen,
                                   byte[] bcdArray, short outOff) {
    for (short idx = 0, idx_bcd = 0; idx < bLen; idx++, idx_bcd += 2) {
      bcdArray[(short)(idx_bcd + outOff)] =
          (byte)(hexArray[(short)(idx + bOff)] >> 8);
      bcdArray[(short)(idx_bcd + outOff + 1)] =
          (byte)(hexArray[(short)(idx + bOff + 1)] & 0x0F);
    }

    return (short)bcdArray.length;
  }

  public static boolean isBCDFormat(byte[] bcdArray, short bOff, short bLen) {
    return false;
  }
}
