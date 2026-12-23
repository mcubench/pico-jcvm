/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API implementation support for the pico-jcvm ROM.
 */

package javacard.framework;

/** Shared implementation for the Java Card 3.0.5 OwnerPINx variants. */
public abstract class OwnerPINxBase extends OwnerPIN implements OwnerPINx {

  OwnerPINxBase(byte tryLimit, byte maxPINSize) throws PINException {
    super(tryLimit, maxPINSize);
  }

  public byte getTryLimit() {
    return getTryLimitForSubclass();
  }

  public void setTryLimit(byte limit) {
    if (limit < 1) {
      PINException.throwIt(PINException.ILLEGAL_VALUE);
    }
    setTryLimitForSubclass(limit);
  }

  public void setTriesRemaining(byte remaining) {
    if (remaining < 0 || remaining > getTryLimit()) {
      PINException.throwIt(PINException.ILLEGAL_VALUE);
    }
    setTriesRemainingForSubclass(remaining);
  }
}
