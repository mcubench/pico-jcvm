/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public final class KeyPair {
  private byte algorithm;
  private short keyLength;
  private PublicKey publicKey;
  private PrivateKey privateKey;

  public static final byte ALG_RSA = 1;

  public static final byte ALG_RSA_CRT = 2;

  public static final byte ALG_DSA = 3;

  public static final byte ALG_EC_F2M = 4;

  public static final byte ALG_EC_FP = 5;

  public static final byte ALG_DH = 6;

  public final void genKeyPair() throws CryptoException {
    CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
  }

  public KeyPair(byte algorithm, short keyLength) throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
  }

  public KeyPair(PublicKey publicKey, PrivateKey privateKey)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
  }

  public PublicKey getPublic() {
    return null;
  }

  public PrivateKey getPrivate() {
    return null;
  }
}
