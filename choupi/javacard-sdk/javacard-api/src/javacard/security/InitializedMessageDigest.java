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
import javacard.framework.JCSystem;
import javacard.framework.SystemException;

public abstract class InitializedMessageDigest extends MessageDigest {
  // Native implementation state, private to the JCVM: a transient array
  // holding [set flag][intermediate hash value][digested byte length].
  private byte[] initialState;

  public abstract void
  setInitialDigest(byte[] initialDigestBuf, short initialDigestOffset,
                   short initialDigestLength, byte[] digestedMsgLenBuf,
                   short digestedMsgLenOffset, short digestedMsgLenLength)
      throws CryptoException;

  public static final class OneShot extends InitializedMessageDigest {
    public static final OneShot open(byte algorithm) throws CryptoException {
      // JCRE-owned temporary instance in RAM; its state is never written to
      // persistent memory and is lost on reset or power loss.
      return (OneShot) RuntimeBridge.oneShotOpen((byte) 5, algorithm,
                                                        (byte) 0, (byte) 0);
    }

    public void close() {
      RuntimeBridge.oneShotClose(this);
    }

    @Override
    public void
    setInitialDigest(byte[] initialDigestBuf, short initialDigestOffset,
                     short initialDigestLength, byte[] digestedMsgLenBuf,
                     short digestedMsgLenOffset, short digestedMsgLenLength)
        throws CryptoException {
      delegate().setInitialDigest(initialDigestBuf, initialDigestOffset,
          initialDigestLength, digestedMsgLenBuf, digestedMsgLenOffset,
          digestedMsgLenLength);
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
    public void reset() {
      delegate().reset();
    }

    @Override
    public void update(byte[] inBuff, short inOffset, short inLength)
        throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
    }

    private InitializedMessageDigest delegate() {
      return (InitializedMessageDigest) RuntimeBridge.oneShotDelegate(this);
    }
  }
}
