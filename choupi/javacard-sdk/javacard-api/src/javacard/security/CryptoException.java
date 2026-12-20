/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

import javacard.framework.CardRuntimeException;

public class CryptoException extends CardRuntimeException {
  public static final short ILLEGAL_VALUE = 1;

  public static final short UNINITIALIZED_KEY = 2;

  public static final short NO_SUCH_ALGORITHM = 3;

  public static final short INVALID_INIT = 4;

  public static final short ILLEGAL_USE = 5;

  public CryptoException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    CryptoException ce = new CryptoException(reason);
    throw ce;
  }
}
