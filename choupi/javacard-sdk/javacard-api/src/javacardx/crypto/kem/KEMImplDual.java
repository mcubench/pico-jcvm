/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.crypto.kem;

/** KEM instance implementing KEM.Encapsulator, KEM.Decapsulator (allocated natively). */
public final class KEMImplDual extends KEMImpl implements KEM.Encapsulator, KEM.Decapsulator {
  KEMImplDual() {}
}
