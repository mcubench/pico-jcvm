/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface RSAPrivateCrtKey extends PrivateKey {
  void setP(byte[] buffer, short offset, short length) throws CryptoException;

  void setQ(byte[] buffer, short offset, short length) throws CryptoException;

  void setDP1(byte[] buffer, short offset, short length) throws CryptoException;

  void setDQ1(byte[] buffer, short offset, short length) throws CryptoException;

  void setPQ(byte[] buffer, short offset, short length) throws CryptoException;

  short getP(byte[] buffer, short offset);

  short getQ(byte[] buffer, short offset);

  short getDP1(byte[] buffer, short offset);

  short getDQ1(byte[] buffer, short offset);

  short getPQ(byte[] buffer, short offset);
}
