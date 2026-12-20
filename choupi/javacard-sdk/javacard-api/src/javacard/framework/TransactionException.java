/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public class TransactionException extends CardRuntimeException {
  public final static short IN_PROGRESS = 1;

  public final static short NOT_IN_PROGRESS = 2;

  public final static short BUFFER_FULL = 3;

  public final static short INTERNAL_FAILURE = 4;

  public final static short ILLEGAL_USE = 5;

  public TransactionException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    TransactionException te = new TransactionException(reason);
    throw te;
  }
}
