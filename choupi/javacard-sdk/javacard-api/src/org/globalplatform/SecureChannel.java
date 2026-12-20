/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

import javacard.framework.*;

public interface SecureChannel extends Shareable
{
  public static final byte AUTHENTICATED = (byte) 0x80;

  public static final byte C_DECRYPTION = (byte) 0x02;

  public static final byte C_MAC = (byte) 0x01;

  public static final byte R_ENCRYPTION = (byte) 0x20;

  public static final byte R_MAC = (byte) 0x10;

  public static final byte NO_SECURITY_LEVEL = (byte) 0x00;

  public static final byte ANY_AUTHENTICATED = (byte) 0x40;

  public short processSecurity(APDU apdu) throws ISOException;

  public short wrap(byte[] baBuffer, short sOffset, short sLength) throws ISOException;

  public short unwrap(byte [] baBuffer, short sOffset, short sLength) throws ISOException;

  public short decryptData(byte[] baBuffer, short sOffset,  short sLength) throws ISOException;

  public short encryptData(byte[] baBuffer, short sOffset, short sLength) throws ISOException;

  public void resetSecurity();

  public byte getSecurityLevel();
}
