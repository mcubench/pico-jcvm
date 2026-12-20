/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

import pico.jcvm.runtime.RuntimeBridge;
import javacard.framework.SystemException;
import javacard.security.InitializedMessageDigest;

public abstract class MessageDigest {
  // Native implementation state. These fields are private to the JCVM
  // implementation and do not alter the Java Card API method signatures.
  private byte algorithm;
  private byte[] inputBuffer;
  private short inputLength;

  public static final byte ALG_NULL = 0;
  public static final byte ALG_SHA = 1;

  public static final byte ALG_MD5 = 2;

  public static final byte ALG_RIPEMD160 = 3;

  public static final byte ALG_SHA_256 = 4;

  public static final byte ALG_SHA_384 = 5;

  public static final byte ALG_SHA_512 = 6;

  public static final byte ALG_SHA_224 = 7;

  public static final byte ALG_SHA3_224 = 8;

  public static final byte ALG_SHA3_256 = 9;

  public static final byte ALG_SHA3_384 = 10;

  public static final byte ALG_SHA3_512 = 11;

  public static final byte LENGTH_MD5 = (byte)16;

  public static final byte LENGTH_RIPEMD160 = (byte)20;

  public static final byte LENGTH_SHA = (byte)20;

  public static final byte LENGTH_SHA_224 = (byte)28;

  public static final byte LENGTH_SHA_256 = (byte)32;

  public static final byte LENGTH_SHA_384 = (byte)48;

  public static final byte LENGTH_SHA_512 = (byte)64;

  public static final byte LENGTH_SHA3_224 = (byte)28;

  public static final byte LENGTH_SHA3_256 = (byte)32;

  public static final byte LENGTH_SHA3_384 = (byte)48;

  public static final byte LENGTH_SHA3_512 = (byte)64;

  protected MessageDigest() {}

  // The API CAP converter requires a Java method body. The ROM-mask build
  // replaces this method with native dispatch before embedding the ROM image.
  public static final MessageDigest getInstance(byte algorithm,
                                                boolean externalAccess)
      throws CryptoException {
    return null;
  }

  public static final InitializedMessageDigest
  getInitializedMessageDigestInstance(byte algorithm, boolean externalAccess)
      throws CryptoException {
    if (externalAccess) {
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    }

    switch (algorithm) {
    default:
      CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
      break;
    }

    return null;
  }

  public abstract byte getAlgorithm();

  public abstract byte getLength();

  public abstract short doFinal(byte[] inBuff, short inOffset, short inLength,
                                byte[] outBuff, short outOffset)
      throws CryptoException;

  public abstract void update(byte[] inBuff, short inOffset, short inLength)
      throws CryptoException;

  public abstract void reset();

  public static final class OneShot extends MessageDigest {
    private OneShot() {}

    public static final OneShot open(byte algorithm) throws CryptoException {
      // JCRE-owned temporary instance in RAM; its state is never written to
      // persistent memory and is lost on reset or power loss.
      return (OneShot) RuntimeBridge.oneShotOpen((byte) 3, algorithm,
                                                        (byte) 0, (byte) 0);
    }

    public void close() {
      RuntimeBridge.oneShotClose(this);
    }

    @Override
    public byte getAlgorithm() {
      return delegate().getAlgorithm();
    }

    @Override
    public byte getLength() {
      return delegate().getLength();
    }

    @Override
    public short doFinal(byte[] inBuff, short inOffset, short inLength,
                         byte[] outBuff, short outOffset)
        throws CryptoException {
      return delegate().doFinal(inBuff, inOffset, inLength, outBuff, outOffset);
    }

    @Override
    public void update(byte[] inBuff, short inOffset, short inLength)
        throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
    }

    @Override
    public void reset() {
      delegate().reset();
    }

    private MessageDigest delegate() {
      return (MessageDigest) RuntimeBridge.oneShotDelegate(this);
    }
  }
}
