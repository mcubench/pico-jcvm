/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry;

import javacard.framework.JCSystem;

public class BioException extends javacard.framework.CardRuntimeException {
  public static final short ILLEGAL_VALUE = (short)1;
  public static final short INVALID_DATA = (short)2;
  public static final short NO_SUCH_BIO_TEMPLATE = (short)3;
  public static final short NO_TEMPLATES_ENROLLED = (short)4;
  public static final short ILLEGAL_USE = (short)5;

  public BioException(short reason) { super(reason); }

  public static void throwIt(short reason) throws BioException {
    BioException be = new BioException(reason);
    throw be;
  }
}
