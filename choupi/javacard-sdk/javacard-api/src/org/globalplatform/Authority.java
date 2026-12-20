/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

import javacard.framework.Shareable;
import javacard.security.CryptoException;

public interface Authority extends Shareable
{
	public final byte  MODE_SIGN=1;

	public final byte  MODE_KEY_RECOVERY=2;

  public void init(byte theMode) throws CryptoException;

  public short sign(byte[] inBuff,
                    short inOffset,
                    short inLength,
                    byte[] sigBuff,
                    short sigOffset)
    throws CryptoException;

  public void update(byte[] inBuff,
                     short inOffset,
                     short inLength)
    throws CryptoException;

  public short recoverKey(byte[] inBuff,
                          short inOffset,
                          short inLength,
                          byte[] outBuff,
                          short outOffset)
    throws CryptoException;
}
