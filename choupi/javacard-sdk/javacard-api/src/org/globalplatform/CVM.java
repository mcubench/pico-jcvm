/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

import javacard.framework.*;

public interface CVM extends Shareable
{
  public static final short CVM_SUCCESS = 0;

  public static final short CVM_FAILURE = -1;

  public static final byte FORMAT_ASCII = (byte) 0x01;

  public static final byte FORMAT_BCD = (byte) 0x02;

  public static final byte FORMAT_HEX = (byte) 0x03;

  public boolean isActive();

  public boolean isSubmitted();

  public boolean isVerified();

  public boolean isBlocked();

  public byte getTriesRemaining();

  public boolean update(byte[] baBuffer, short sOffset, byte bLength, byte bFormat);

  public boolean resetState();

  public boolean blockState();

  public boolean resetAndUnblockState();

  public boolean setTryLimit(byte bTryLimit);

  public short verify(byte[] baBuffer, short sOffset, byte bLength, byte bFormat);
}
