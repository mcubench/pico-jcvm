/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface ECPublicKey extends PublicKey, ECKey {
  public void setW(byte[] buffer, short offset, short length)
      throws CryptoException;

  public short getW(byte[] buffer, short offset) throws CryptoException;
}
