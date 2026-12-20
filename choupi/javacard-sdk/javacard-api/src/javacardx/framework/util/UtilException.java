/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.util;

import javacard.framework.CardRuntimeException;

public class UtilException extends CardRuntimeException {
  public static final short ILLEGAL_VALUE = 1;

  public static final short TYPE_MISMATCHED = 2;

  public UtilException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    UtilException ue = new UtilException(reason);
    throw ue;
  }
}
