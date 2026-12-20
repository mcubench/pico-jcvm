/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public class SystemException extends CardRuntimeException {
  public static final short ILLEGAL_VALUE = 1;

  public static final short NO_TRANSIENT_SPACE = 2;

  public static final short ILLEGAL_TRANSIENT = 3;

  public static final short ILLEGAL_AID = 4;

  public static final short NO_RESOURCE = 5;

  public static final short ILLEGAL_USE = 6;

  public SystemException(short reason) { super(reason); }

  public static void throwIt(short reason) throws SystemException {
    SystemException se = new SystemException(reason);
    throw se;
  }
}
