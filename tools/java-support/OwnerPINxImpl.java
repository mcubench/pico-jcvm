/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API implementation support for the pico-jcvm ROM.
 */

package javacard.framework;

/** Owner PIN implementation with an adjustable try limit. */
public final class OwnerPINxImpl extends OwnerPINxBase implements OwnerPINx {

  public OwnerPINxImpl(byte tryLimit, byte maxPINSize) throws PINException {
    super(tryLimit, maxPINSize);
  }
}
