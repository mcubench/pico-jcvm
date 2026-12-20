/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

import java.lang.RuntimeException;

public class CardRuntimeException extends RuntimeException {
  private short reason;

  public CardRuntimeException(short reason) { this.reason = reason; }

  public short getReason() { return this.reason; }

  public void setReason(short reason) { this.reason = reason; }

  public static void throwIt(short reason) throws CardRuntimeException {
    CardRuntimeException exception = new CardRuntimeException(reason);
    throw exception;
  }
}
