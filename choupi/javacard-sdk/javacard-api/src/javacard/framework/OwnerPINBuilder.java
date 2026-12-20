/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public class OwnerPINBuilder {
  public static final byte OWNER_PIN = (byte)1;

  public static final byte OWNER_PIN_X = (byte)2;

  public static final byte OWNER_PIN_X_WITH_PREDECREMENT = (byte)3;

  private OwnerPINBuilder() {}

  public static PIN buildOwnerPIN(byte tryLimit, byte maxPINSize,
                                  byte ownerPINType) throws PINException {
    return OwnerPINBuilderProvider.build(tryLimit, maxPINSize, ownerPINType);
  }
}
