/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface SignatureMessageRecovery {
  public void init(Key theKey, byte theMode) throws CryptoException;

  public short beginVerify(byte[] sigAndRecDataBuff, short buffOffset,
                           short sigLength) throws CryptoException;

  public short sign(byte[] inBuff, short inOffset, short inLength,
                    byte[] sigBuff, short sigOffset, short[] recMsgLen,
                    short recMsgLenOffset) throws CryptoException;

  public boolean verify(byte[] inBuff, short inOffset, short inLength)
      throws CryptoException;

  public byte getAlgorithm();

  public short getLength() throws CryptoException;

  public void update(byte[] inBuff, short inOffset, short inLength)
      throws CryptoException;
}
