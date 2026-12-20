/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

public class UserException extends CardException {
  public UserException() { this((short)0); }

  public UserException(short reason) { super(reason); }

  public static void throwIt(short reason) throws UserException {
    UserException ue = new UserException(reason);
    throw ue;
  }
}
