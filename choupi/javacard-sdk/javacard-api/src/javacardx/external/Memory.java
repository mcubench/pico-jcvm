/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.external;

public final class Memory {
  public static final byte MEMORY_TYPE_MIFARE = (byte)1;

  public static final byte MEMORY_TYPE_EXTENDED_STORE = (byte)2;

  public static final MemoryAccess getMemoryAccessInstance(
      byte memoryType, short[] memorySize, short memorySizeOffset)
      throws ExternalException {
    return null;
  }
}
