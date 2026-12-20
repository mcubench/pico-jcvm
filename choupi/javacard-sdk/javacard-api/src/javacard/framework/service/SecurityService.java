/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

public interface SecurityService extends Service {
  public final static byte PROPERTY_INPUT_CONFIDENTIALITY = 1;

  public final static byte PROPERTY_INPUT_INTEGRITY = 2;

  public final static byte PROPERTY_OUTPUT_CONFIDENTIALITY = 4;

  public final static byte PROPERTY_OUTPUT_INTEGRITY = 8;

  public final static short PRINCIPAL_CARDHOLDER = 1;

  public final static short PRINCIPAL_CARD_ISSUER = 2;

  public final static short PRINCIPAL_APP_PROVIDER = 3;

  public boolean isAuthenticated(short principal) throws ServiceException;

  public boolean isChannelSecure(byte properties) throws ServiceException;

  public boolean isCommandSecure(byte properties) throws ServiceException;
}
