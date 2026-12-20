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

public interface GPRegistryEntry extends Shareable
{
  public static final byte PRIVILEGE_AUTHORIZED_MANAGEMENT = (byte) 0x09;

  public static final byte PRIVILEGE_CARD_LOCK = (byte) 0x03;

  public static final byte PRIVILEGE_CARD_RESET = (byte) 0x05;

  public static final byte PRIVILEGE_CARD_TERMINATE = (byte) 0x04;

  public static final byte PRIVILEGE_CVM_MANAGEMENT = (byte) 0x06;

  public static final byte PRIVILEGE_DAP_VERIFICATION = (byte) 0x01;

  public static final byte PRIVILEGE_DELEGATED_MANAGEMENT = (byte) 0x02;

  public static final byte PRIVILEGE_FINAL_APPLICATION = (byte) 0x0E;

  public static final byte PRIVILEGE_GLOBAL_DELETE = (byte) 0x0B;

  public static final byte PRIVILEGE_GLOBAL_LOCK = (byte) 0x0C;

  public static final byte PRIVILEGE_GLOBAL_REGISTRY = (byte) 0x0D;

  public static final byte PRIVILEGE_GLOBAL_SERVICE = (byte) 0x0F;

  public static final byte PRIVILEGE_MANDATED_DAP = (byte) 0x07;

  public static final byte PRIVILEGE_RECEIPT_GENERATION = (byte) 0x10;

  public static final byte PRIVILEGE_SECURITY_DOMAIN = (byte) 0x00;

  public static final byte PRIVILEGE_TOKEN_VERIFICATION = (byte) 0x0A;

  public static final byte PRIVILEGE_TRUSTED_PATH = (byte) 0x08;

  public static final byte PRIVILEGE_CIPHERED_LOAD_FILE_DATA_BLOCK = (byte) 0x11;

  public static final byte PRIVILEGE_CONTACTLESS_ACTIVATION = (byte) 0x12;

  public static final byte PRIVILEGE_CONTACTLESS_SELF_ACTIVATION = (byte) 0x13;

  public void deregisterService(short sServiceName) throws ISOException;

  public AID getAID();

  public short getPrivileges(byte[] baBuffer, short sOffset) throws ArrayIndexOutOfBoundsException;

  public byte getState();

  public byte getCardState();

  public boolean isAssociated(AID sdAID);

  public boolean isPrivileged(byte bPrivilege);

  public void registerService(short sServiceName) throws ISOException;

  public boolean setState(byte bState);

  public GPRegistryEntry getRegistryEntry(AID aid);

  public boolean setCardLifeCycleState(byte bState);

  public GlobalService getService(AID serverAID, short sServiceName);
}
