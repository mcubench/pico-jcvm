/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface AESKey extends SecretKey {
  void setKey(byte[] keyData, short kOff) throws CryptoException,
                                                 NullPointerException,
                                                 ArrayIndexOutOfBoundsException;

  byte getKey(byte[] keyData, short kOff) throws CryptoException;
}
