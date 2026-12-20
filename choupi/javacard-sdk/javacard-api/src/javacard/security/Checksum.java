/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;
public abstract class Checksum {
  public static final byte ALG_ISO3309_CRC16 = 1;

  public static final byte ALG_ISO3309_CRC32 = 2;

  public static final Checksum getInstance(byte algorithm,
                                           boolean externalAccess)
      throws CryptoException {
    if (externalAccess) {
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    }

    switch (algorithm) {
    case ALG_ISO3309_CRC16:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    case ALG_ISO3309_CRC32:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    default:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    }
    return null;
  }

  protected Checksum() {}

  public abstract void init(byte[] bArray, short bOff, short bLen)
      throws CryptoException;

  public abstract byte getAlgorithm();

  public abstract short doFinal(byte[] inBuff, short inOffset, short inLength,
                                byte[] outBuff, short outOffset);

  public abstract void update(byte[] inBuff, short inOffset, short inLength);
}
