/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.external;

import javacard.framework.CardRuntimeException;

public class ExternalException extends CardRuntimeException {
  public static final short NO_SUCH_SUBSYSTEM = 1;

  public static final short INVALID_PARAM = 2;

  public static final short INTERNAL_ERROR = 3;

  public ExternalException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    ExternalException ee = new ExternalException(reason);
    throw ee;
  }
}
