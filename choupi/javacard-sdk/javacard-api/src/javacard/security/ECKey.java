/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

public interface ECKey {
  public void setFieldFP(byte[] buffer, short offset, short length)
      throws CryptoException;

  public void setFieldF2M(short e) throws CryptoException;

  public void setFieldF2M(short e1, short e2, short e3) throws CryptoException;

  public void setA(byte[] buffer, short offset, short length)
      throws CryptoException;

  public void setB(byte[] buffer, short offset, short length)
      throws CryptoException;

  public void setG(byte[] buffer, short offset, short length)
      throws CryptoException;

  public void setR(byte[] buffer, short offset, short length)
      throws CryptoException;

  public void setK(short K);

  public short getField(byte[] buffer, short offset) throws CryptoException;

  public short getA(byte[] buffer, short offset) throws CryptoException;

  public short getB(byte[] buffer, short offset) throws CryptoException;

  public short getG(byte[] buffer, short offset) throws CryptoException;

  public short getR(byte[] buffer, short offset) throws CryptoException;

  public short getK() throws CryptoException;

  void copyDomainParametersFrom(ECKey ecKey) throws CryptoException;
}
