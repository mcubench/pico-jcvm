/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface RSAPrivateKey extends PrivateKey {
  void setModulus(byte[] buffer, short offset, short length)
      throws CryptoException;

  void setExponent(byte[] buffer, short offset, short length)
      throws CryptoException;

  short getModulus(byte[] buffer, short offset);

  short getExponent(byte[] buffer, short offset);
}
