/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

import javacard.framework.APDU;

public interface Service {
  public boolean processDataIn(APDU apdu);

  public boolean processCommand(APDU apdu);

  public boolean processDataOut(APDU apdu);
}
