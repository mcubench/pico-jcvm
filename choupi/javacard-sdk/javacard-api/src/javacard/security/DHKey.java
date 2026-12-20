/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.Signature;

public interface DHKey {
  void setP(byte[] buffer, short offset, short length) throws CryptoException;

  void setQ(byte[] buffer, short offset, short length) throws CryptoException;

  void setG(byte[] buffer, short offset, short length) throws CryptoException;

  short getP(byte[] buffer, short offset);

  short getQ(byte[] buffer, short offset);

  short getG(byte[] buffer, short offset);
}
