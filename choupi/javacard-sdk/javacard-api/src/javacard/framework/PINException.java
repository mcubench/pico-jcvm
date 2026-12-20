/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public class PINException extends CardRuntimeException {
  public static final short ILLEGAL_VALUE = 1;
  public static final short ILLEGAL_STATE = 2;

  public PINException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    PINException instance = new PINException(reason);
    throw instance;
  }
}
