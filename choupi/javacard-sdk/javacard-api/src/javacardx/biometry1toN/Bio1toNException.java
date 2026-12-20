/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry1toN;

public class Bio1toNException extends javacard.framework.CardRuntimeException {
  public static final short ILLEGAL_VALUE = (short)1;
  public static final short INVALID_DATA = (short)2;
  public static final short UNSUPPORTED_BIO_TYPE = (short)3;
  public static final short NO_BIO_TEMPLATE_ENROLLED = (short)4;
  public static final short ILLEGAL_USE = (short)5;
  public static final short BIO_TEMPLATE_DATA_CAPACITY_EXCEEDED = (short)6;
  public static final short MISMATCHED_BIO_TYPE = (short)7;

  public Bio1toNException(short reason) { super(reason); }

  public static void throwIt(short reason) throws Bio1toNException {
    Bio1toNException bne = new Bio1toNException(reason);
    throw bne;
  }
}
