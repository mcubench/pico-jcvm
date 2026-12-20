/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.apdu.util;

public class APDUUtil {
  public static byte getCLAChannel(byte CLAbyte) {
    int cla = CLAbyte & 0xFF;
    if (!isValidCLA(CLAbyte)) {
      return 0;
    }
    if ((cla & 0x40) == 0) {
      return (byte)(cla & 0x03);
    }
    return (byte)((cla & 0x0F) + 4);
  }

  public static boolean isSecureMessagingCLA(byte CLAbyte) {
    if (!isValidCLA(CLAbyte)) {
      return false;
    }
    int cla = CLAbyte & 0xFF;
    return (cla & 0x40) == 0
        ? (cla & 0x0C) != 0
        : (cla & 0x20) != 0;
  }

  public static boolean isCommandChainingCLA(byte CLAbyte) {
    return isValidCLA(CLAbyte) && (CLAbyte & 0x10) != 0;
  }

  public static boolean isISOInterindustryCLA(byte CLAbyte) {
    return (CLAbyte & 0x80) == 0;
  }

  public static boolean isValidCLA(byte CLAbyte) {
    int cla = CLAbyte & 0xFF;
    return cla != 0xFF && (cla & 0xE0) != 0x20;
  }
}
