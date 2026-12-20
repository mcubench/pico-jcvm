/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.string;

import javacard.framework.Util;

public final class StringUtil {
  public static final byte UTF_8 = (byte)0x01;

  public static final byte UTF_16 = (byte)0x02;

  public static final byte UTF_16_LE = (byte)0x03;

  public static final byte UTF_16_BE = (byte)0x04;

  public static final byte UCS_2 = (byte)0x05;

  public static final byte GSM_7 = (byte)0x06;

  public static final byte ISO_8859_1 = (byte)0x07;

  public static final byte PROP_ENCODING_EXT = (byte)0x40;

  public static short codePointCount(byte[] aString, short offset,
                                     short length) {
    return 0;
  }

  public static short codePointAt(byte[] aString, short offset, short length,
                                  short index, byte[] dstBuffer,
                                  short dstOffset) {
    return 0;
  }

  public static short codePointBefore(byte[] aString, short offset,
                                      short length, short index,
                                      byte[] dstBuffer, short dstOffset) {
    return 0;
  }

  public static short offsetByCodePoints(byte[] aString, short offset,
                                         short length, short index,
                                         short codePointOffset) {
    return 0;
  }

  public static short compare(boolean ignoreCase, byte[] aString, short offset,
                              short length, byte[] anotherString, short ooffset,
                              short olength) {
    return -1;
  }

  public static short indexOf(byte[] aString, short offset, short length,
                              byte[] subString, short soffset, short slength) {
    return -1;
  }

  public static short replace(byte[] srcString, short srcOffset,
                              short srcLength, byte[] oldSubstring,
                              short oOffset, short oLength, byte[] newSubstring,
                              short nOffset, short nLength, byte[] dstString,
                              short dstOffset) {
    return -1;
  }

  public static short toLowerCase(byte[] srcString, short srcOffset,
                                  short srcLength, byte[] dstString,
                                  short dstOffset) {
    return -1;
  }

  public static short toUpperCase(byte[] srcString, short srcOffset,
                                  short srcLength, byte[] dstString,
                                  short dstOffset) {
    return -1;
  }

  public static short trim(byte[] srcString, short srcOffset, short srcLength,
                           byte[] dstString, short dstOffset) {
    return -1;
  }

  public static short valueOf(boolean b, byte[] dstString, short dstOffset) {
    if (b) {
      dstString[dstOffset] = 0x74;
      dstString[(short)(dstOffset + 1)] = 0x72;
      dstString[(short)(dstOffset + 2)] = 0x75;
      dstString[(short)(dstOffset + 3)] = 0x65;
      return (short)4;
    } else {
      dstString[dstOffset] = 0x66;
      dstString[(short)(dstOffset + 1)] = 0x61;
      dstString[(short)(dstOffset + 2)] = 0x6C;
      dstString[(short)(dstOffset + 3)] = 0x73;
      dstString[(short)(dstOffset + 4)] = 0x65;
      return (short)5;
    }
  }

  public static boolean parseBoolean(byte[] aString, short offset,
                                     short length) {
    if (aString == null) {
      return false;
    }

    if (aString.length != 4) {
      return false;
    }

    return ((aString[offset] == 0x74  ||
             aString[offset] == 0x54 ) &&
            (aString[(short)(offset + 1)] == 0x72  ||
             aString[(short)(offset + 1)] == 0x52 ) &&
            (aString[(short)(offset + 2)] == 0x75  ||
             aString[(short)(offset + 2)] == 0x55 ) &&
            (aString[(short)(offset + 3)] == 0x65  ||
             aString[(short)(offset + 3)] == 0x45 ));
  }

  public static short valueOf(short i, byte[] dstString, short dstOffset) {
    return -1;
  }

  public static short parseShortInteger(byte[] aString, short offset,
                                        short length) {
    return -1;
  }

  public static short valueOf(short[] l, byte[] dstString, short dstOffset) {
    return -1;
  }

  public static short parseLongInteger(byte[] aString, short offset,
                                       short length, short[] integer,
                                       short ioffset) {
    return -1;
  }

  public static short convertTo(byte[] srcString, short srcOffset,
                                short srcLength, byte[] dstString,
                                short dstOffset, byte encoding) {
    return -1;
  }

  public static short convertFrom(byte[] srcString, short srcOffset,
                                  short srcLength, byte[] dstString,
                                  short dstOffset, byte encoding) {
    return -1;
  }

  public static boolean check(byte[] aString, short offset, short length) {
    return false;
  }

  public static boolean startsWith(byte[] aString, short offset, short length,
                                   byte[] prefix, short poffset, short plength,
                                   short codePointCount) {
    return false;
  }

  public static boolean endsWith(byte[] aString, short offset, short length,
                                 byte[] suffix, short soffset, short slength,
                                 short codePointCount) {
    return false;
  }

  public static short substring(byte[] srcString, short srcOffset,
                                short srcLength, short codePointBeginIndex,
                                short codePointEndIndex, byte[] dstString,
                                short dstOffset) {
    return -1;
  }
}
