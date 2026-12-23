/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

/**
 * VM-owned storage for the supported Java Card key interfaces.
 *
 * <p>Instances are allocated and initialized by the native KeyBuilder
 * implementation. Method bodies here are converter-compatible placeholders;
 * the ROM-mask override manifest replaces every operational method with a
 * native VM entry point.</p>
 */
public final class NativeKey implements AESKey, DESKey, HMACKey, RSAPublicKey,
    RSAPrivateKey, RSAPrivateCrtKey, ECPublicKey, ECPrivateKey {
  private byte type;
  private short size;
  private byte[] keyData;
  private byte[] transientInitialized;
  private boolean persistentInitialized;
  private byte[] modulus;
  private byte[] exponent;
  private byte[] p;
  private byte[] q;
  private byte[] dp;
  private byte[] dq;
  private byte[] pq;
  private short[] lengths;
  private byte[] ecField;
  private byte[] ecA;
  private byte[] ecB;
  private byte[] ecG;
  private byte[] ecR;
  private byte[] ecW;
  private byte[] ecS;
  private short ecK;
  private short[] ecLengths;

  public boolean isInitialized() { return false; }
  public void clearKey() {}
  public byte getType() { return 0; }
  public short getSize() { return 0; }

  public void setKey(byte[] keyData, short offset) {}
  public void setKey(byte[] keyData, short offset, short length) {}
  public byte getKey(byte[] keyData, short offset) { return 0; }

  public void setModulus(byte[] buffer, short offset, short length) {}
  public short getModulus(byte[] buffer, short offset) { return 0; }
  public void setExponent(byte[] buffer, short offset, short length) {}
  public short getExponent(byte[] buffer, short offset) { return 0; }
  public void setP(byte[] buffer, short offset, short length) {}
  public short getP(byte[] buffer, short offset) { return 0; }
  public void setQ(byte[] buffer, short offset, short length) {}
  public short getQ(byte[] buffer, short offset) { return 0; }
  public void setDP1(byte[] buffer, short offset, short length) {}
  public short getDP1(byte[] buffer, short offset) { return 0; }
  public void setDQ1(byte[] buffer, short offset, short length) {}
  public short getDQ1(byte[] buffer, short offset) { return 0; }
  public void setPQ(byte[] buffer, short offset, short length) {}
  public short getPQ(byte[] buffer, short offset) { return 0; }

  public void setFieldFP(byte[] buffer, short offset, short length) {}
  public void setFieldF2M(short e) {}
  public void setFieldF2M(short e1, short e2, short e3) {}
  public void setA(byte[] buffer, short offset, short length) {}
  public void setB(byte[] buffer, short offset, short length) {}
  public void setG(byte[] buffer, short offset, short length) {}
  public void setR(byte[] buffer, short offset, short length) {}
  public void setK(short cofactor) {}
  public short getField(byte[] buffer, short offset) { return 0; }
  public short getA(byte[] buffer, short offset) { return 0; }
  public short getB(byte[] buffer, short offset) { return 0; }
  public short getG(byte[] buffer, short offset) { return 0; }
  public short getR(byte[] buffer, short offset) { return 0; }
  public short getK() { return 0; }
  public void copyDomainParametersFrom(ECKey ecKey) {}
  public void setW(byte[] buffer, short offset, short length) {}
  public short getW(byte[] buffer, short offset) { return 0; }
  public void setS(byte[] buffer, short offset, short length) {}
  public short getS(byte[] buffer, short offset) { return 0; }
}
