/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

import pico.jcvm.runtime.RuntimeBridge;

public class RandomData {
  public static final byte ALG_PSEUDO_RANDOM = 1;

  public static final byte ALG_SECURE_RANDOM = 2;

  public static final byte ALG_TRNG = 3;

  public static final byte ALG_PRESEEDED_DRBG = 4;

  public static final byte ALG_FAST = 5;

  public static final byte ALG_KEYGENERATION = 6;

  protected RandomData() {}

  public static final RandomData getInstance(byte algorithm)
      throws CryptoException {
    return RandomDataProvider.getInstance(algorithm);
  }

  public void generateData(byte[] buffer, short offset, short length)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
  }

  public short nextBytes(byte[] buffer, short offset, short length)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    return 0;
  }

  public void setSeed(byte[] buffer, short offset, short length) {
    // Unsupported providers do not retain seed material.
  }

  public byte getAlgorithm() { return 0; }

  public static final class OneShot extends RandomData {
    public static final OneShot open(byte algorithm) throws CryptoException {
      // JCRE-owned temporary instance in RAM; nothing is written to persistent
      // memory.
      return (OneShot) RuntimeBridge.oneShotOpen((byte) 4, algorithm,
                                                        (byte) 0, (byte) 0);
    }

    public void close() {
      RuntimeBridge.oneShotClose(this);
    }

    @Override
    public byte getAlgorithm() {
      RuntimeBridge.oneShotDelegate(this);
      return ALG_SECURE_RANDOM;
    }

    @Override
    public void generateData(byte[] buffer, short offset, short length) {
      RuntimeBridge.oneShotRandom(this, buffer, offset, length);
    }

    @Override
    public short nextBytes(byte[] buffer, short offset, short length)
        throws CryptoException {
      RuntimeBridge.oneShotRandom(this, buffer, offset, length);
      return (short) (offset + length);
    }

    @Override
    public void setSeed(byte[] buffer, short offset, short length) {
      // The secure generator is reseeded by the platform; supplemental seed
      // material is checked and otherwise ignored, as in getInstance().
      RuntimeBridge.oneShotDelegate(this);
      if (buffer == null) {
        throw new NullPointerException();
      }
      if (offset < 0 || length < 0 || offset > buffer.length - length) {
        throw new ArrayIndexOutOfBoundsException();
      }
    }
  }
}
