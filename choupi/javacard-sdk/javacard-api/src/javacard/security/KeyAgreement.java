/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public abstract class KeyAgreement extends Object {
  private byte algorithm;
  private PrivateKey privateKey;

  public static final byte ALG_EC_SVDP_DH = 1;

  public static final byte ALG_EC_SVDP_DH_KDF = 1;

  public static final byte ALG_EC_SVDP_DHC = 2;

  public static final byte ALG_EC_SVDP_DHC_KDF = 2;

  public static final byte ALG_EC_SVDP_DH_PLAIN = 3;

  public static final byte ALG_EC_SVDP_DHC_PLAIN = 4;

  public static final byte ALG_EC_PACE_GM = 5;

  public static final byte ALG_EC_SVDP_DH_PLAIN_XY = 6;

  public static final byte ALG_DH_PLAIN = 7;

  protected KeyAgreement() {}

  public static final KeyAgreement getInstance(byte algorithm,
                                               boolean externalAccess)
      throws CryptoException {
    switch (algorithm) {
    case ALG_EC_SVDP_DH:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    case ALG_EC_SVDP_DHC:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    case ALG_EC_PACE_GM:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    case ALG_EC_SVDP_DH_PLAIN_XY:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    case ALG_DH_PLAIN:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    default:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    }
    return null;
  }

  public abstract void init(PrivateKey privKey) throws CryptoException;

  public abstract byte getAlgorithm();

  public abstract short generateSecret(byte[] publicData, short publicOffset,
                                       short publicLength, byte[] secret,
                                       short secretOffset)
      throws CryptoException;
}
