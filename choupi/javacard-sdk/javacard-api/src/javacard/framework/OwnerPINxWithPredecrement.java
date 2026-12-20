/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public interface OwnerPINxWithPredecrement extends OwnerPINx {
  byte decrementTriesRemaining();

  @Override
  boolean check(byte[] pin, short offset, byte length)
      throws PINException, ArrayIndexOutOfBoundsException, NullPointerException;
}
