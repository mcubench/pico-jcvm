/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public interface OwnerPINx extends PIN {
  void update(byte[] pin, short offset, byte length) throws PINException;

  byte getTryLimit();

  void setTryLimit(byte limit);

  void setTriesRemaining(byte remaining);
}
