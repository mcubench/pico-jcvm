/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.security.pqc;

import javacard.security.CryptoException;
import javacard.security.NamedParameterSpec;

/**
 * VM-owned storage shared by the ML-KEM / ML-DSA key classes.
 *
 * <p>Allocated and initialized by the native PQCKeyFactory; every method is
 * replaced by a native entry point. The encoding is split across up to four
 * arrays so that no persistent record exceeds the flash journal entry limit.
 * The final subclasses only choose the implemented key interface.</p>
 */
public abstract class PQCKeyImpl {
  private short parameterSet;
  private byte flags;
  private boolean persistentInitialized;
  private byte[] transientInitialized;
  private NamedParameterSpec params;
  private byte[] data0;
  private byte[] data1;
  private byte[] data2;
  private byte[] data3;

  PQCKeyImpl() {}

  public boolean isInitialized() { return false; }
  public void clearKey() {}
  public byte getType() { return 0; }
  public short getSize() { return 0; }
  public NamedParameterSpec getParams() { return null; }
  public short getEncodingLength() { return 0; }
  public short getEncoded(byte[] value, short offset) { return 0; }
  public void setEncoded(byte[] value, short offset, short length)
      throws CryptoException {}
  public short getPublicKey(byte[] value, short offset) { return 0; }
}
