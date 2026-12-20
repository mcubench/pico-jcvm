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

public interface GlobalService extends Shareable
{
  public static final byte KEY_ACCESS_ANY = (byte) 0x00;

  public static final byte KEY_ACCESS_SECURITY_DOMAIN = (byte) 0x01;

  public static final byte KEY_ACCESS_APPLICATION = (byte) 0x02;

  public static final byte KEY_TYPE_AES = (byte) 0x88;

  public static final byte KEY_TYPE_3DES = (byte) 0x81;

  public static final byte KEY_TYPE_3DES_CBC = (byte) 0x82;

  public static final byte KEY_TYPE_DES = (byte) 0x80;

  public static final byte KEY_TYPE_DES_CBC = (byte) 0x84;

  public static final byte KEY_TYPE_DES_ECB = (byte) 0x83;

  public static final byte KEY_TYPE_EXTENDED = (byte) 0xFF;

  public static final byte KEY_TYPE_HMAC_SHA1 = (byte) 0x90;

  public static final byte KEY_TYPE_HMAC_SHA1_160 = (byte) 0x91;

  public static final byte KEY_TYPE_RSA_PRIVATE_CRT_P = (byte) 0xA4;

  public static final byte KEY_TYPE_RSA_PRIVATE_CRT_Q = (byte) 0xA5;

  public static final byte KEY_TYPE_RSA_PRIVATE_CRT_PQ = (byte) 0xA6;

  public static final byte KEY_TYPE_RSA_PRIVATE_CRT_DP1 = (byte) 0xA7;

  public static final byte KEY_TYPE_RSA_PRIVATE_CRT_DQ1 = (byte) 0xA8;

  public static final byte KEY_TYPE_RSA_PRIVATE_EXPONENT = (byte) 0xA3;

  public static final byte KEY_TYPE_RSA_PRIVATE_MODULUS = (byte) 0xA2;

  public static final byte KEY_TYPE_RSA_PUBLIC_EXPONENT = (byte) 0xA0;

  public static final byte KEY_TYPE_RSA_PUBLIC_MODULUS = (byte) 0xA1;

  public static final byte KEY_USAGE_COMPUTATION_DECIPHERMENT = (byte) 0x40;

  public static final byte KEY_USAGE_CONFIDENTIALITY = (byte) 0x08;

  public static final byte KEY_USAGE_CRYPTOGRAPHIC_AUTHORIZATION = (byte) 0x01;

  public static final byte KEY_USAGE_CRYPTOGRAPHIC_CHECKSUM = (byte) 0x04;

  public static final byte KEY_USAGE_DIGITAL_SIGNATURE = (byte) 0x02;

  public static final byte KEY_USAGE_SM_COMMAND = (byte) 0x10;

  public static final byte KEY_USAGE_SM_RESPONSE = (byte) 0x20;

  public static final byte KEY_USAGE_VERIFICATION_ENCIPHERMENT = (byte) 0x80;

  public Shareable getServiceInterface(GPRegistryEntry clientRegistryEntry, short sServiceName, byte[] baBuffer, short sOffset, short sLength) throws ISOException;
}
