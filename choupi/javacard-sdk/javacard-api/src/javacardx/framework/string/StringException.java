/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.string;

import javacard.framework.CardRuntimeException;

public class StringException extends CardRuntimeException {
  public static final short UNSUPPORTED_ENCODING = 1;

  public static final short ILLEGAL_NUMBER_FORMAT = 2;

  public static final short INVALID_BYTE_SEQUENCE = 3;

  public StringException(short reason) { super(reason); }

  public static void throwIt(short reason) {
    throw new StringException(reason);
  }
}
