/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

import javacard.framework.CardRuntimeException;
import javacard.framework.JCSystem;

public class ServiceException extends CardRuntimeException {
  public static final short ILLEGAL_PARAM = 1;

  public static final short DISPATCH_TABLE_FULL = 2;

  public static final short COMMAND_DATA_TOO_LONG = 3;

  public static final short CANNOT_ACCESS_IN_COMMAND = 4;

  public static final short CANNOT_ACCESS_OUT_COMMAND = 5;

  public static final short COMMAND_IS_FINISHED = 6;

  public static final short REMOTE_OBJECT_NOT_EXPORTED = 7;

  public ServiceException(short reason) { super(reason); }

  public static void throwIt(short reason) throws ServiceException {
    ServiceException se = new ServiceException(reason);
    throw se;
  }
}
