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
import javacardx.crypto.Cipher;

public abstract class Signature implements SignatureMessageRecovery {
  public static final byte ALG_DES_MAC4_NOPAD = 1;

  public static final byte ALG_DES_MAC8_NOPAD = 2;

  public static final byte ALG_DES_MAC4_ISO9797_M1 = 3;

  public static final byte ALG_DES_MAC8_ISO9797_M1 = 4;

  public static final byte ALG_DES_MAC4_ISO9797_M2 = 5;

  public static final byte ALG_DES_MAC8_ISO9797_M2 = 6;

  public static final byte ALG_DES_MAC4_PKCS5 = 7;

  public static final byte ALG_DES_MAC8_PKCS5 = 8;

  public static final byte ALG_RSA_SHA_ISO9796 = 9;

  public static final byte ALG_RSA_SHA_PKCS1 = 10;

  public static final byte ALG_RSA_MD5_PKCS1 = 11;

  public static final byte ALG_RSA_RIPEMD160_ISO9796 = 12;

  public static final byte ALG_RSA_RIPEMD160_PKCS1 = 13;

  public static final byte ALG_DSA_SHA = 14;

  public static final byte ALG_RSA_SHA_RFC2409 = 15;

  public static final byte ALG_RSA_MD5_RFC2409 = 16;

  public static final byte ALG_ECDSA_SHA = 17;

  public static final byte ALG_AES_MAC_128_NOPAD = 18;

  public static final byte ALG_AES_CMAC_128 = 49;

  public static final byte ALG_DES_MAC4_ISO9797_1_M2_ALG3 = 19;

  public static final byte ALG_DES_MAC8_ISO9797_1_M2_ALG3 = 20;

  public static final byte ALG_RSA_SHA_PKCS1_PSS = 21;

  public static final byte ALG_RSA_MD5_PKCS1_PSS = 22;

  public static final byte ALG_RSA_RIPEMD160_PKCS1_PSS = 23;

  public static final byte ALG_HMAC_SHA1 = 24;

  public static final byte ALG_HMAC_SHA_256 = 25;

  public static final byte ALG_HMAC_SHA_384 = 26;

  public static final byte ALG_HMAC_SHA_512 = 27;

  public static final byte ALG_HMAC_MD5 = 28;

  public static final byte ALG_HMAC_RIPEMD160 = 29;

  public static final byte ALG_RSA_SHA_ISO9796_MR = 30;

  public static final byte ALG_RSA_RIPEMD160_ISO9796_MR = 31;

  public static final byte ALG_KOREAN_SEED_MAC_NOPAD = 32;

  public static final byte ALG_ECDSA_SHA_256 = 33;

  public static final byte ALG_ECDSA_SHA_384 = 34;

  public static final byte ALG_AES_MAC_192_NOPAD = 35;

  public static final byte ALG_AES_MAC_256_NOPAD = 36;
  public static final byte ALG_ECDSA_SHA_224 = 37;
  public static final byte ALG_ECDSA_SHA_512 = 38;
  public static final byte ALG_RSA_SHA_224_PKCS1 = 39;
  public static final byte ALG_RSA_SHA_256_PKCS1 = 40;
  public static final byte ALG_RSA_SHA_384_PKCS1 = 41;
  public static final byte ALG_RSA_SHA_512_PKCS1 = 42;
  public static final byte ALG_RSA_SHA_224_PKCS1_PSS = 43;
  public static final byte ALG_RSA_SHA_256_PKCS1_PSS = 44;
  public static final byte ALG_RSA_SHA_384_PKCS1_PSS = 45;
  public static final byte ALG_RSA_SHA_512_PKCS1_PSS = 46;

  public static final byte ALG_DES_MAC4_ISO9797_1_M1_ALG3 = 47;

  public static final byte ALG_DES_MAC8_ISO9797_1_M1_ALG3 = 48;

  public static final byte SIG_CIPHER_DES_MAC4 = 1;
  public static final byte SIG_CIPHER_DES_MAC8 = 2;
  public static final byte SIG_CIPHER_RSA = 3;
  public static final byte SIG_CIPHER_DSA = 4;
  public static final byte SIG_CIPHER_ECDSA = 5;

  public static final byte SIG_CIPHER_ECDSA_PLAIN = 9;

  public static final byte SIG_CIPHER_AES_MAC128 = 6;
  public static final byte SIG_CIPHER_AES_CMAC128 = 10;

  public static final byte SIG_CIPHER_ML_DSA = 21;

  public static final byte SIG_CIPHER_ML_DSA_EXTERNAL_MU = 22;

  public static final byte SIG_CIPHER_ML_DSA_EXPAND_SEED = 23;

  public static final byte SIG_CIPHER_ML_DSA_EXTERNAL_MU_EXPAND_SEED = 24;

  public static final byte SIG_CIPHER_FN_DSA = (byte) 0x70;

  public static final byte SIG_CIPHER_FN_DSA_EXTERNAL_MU = (byte) 0x71;
  public static final byte SIG_CIPHER_HMAC = 7;
  public static final byte SIG_CIPHER_KOREAN_SEED_MAC = 8;

  public static final byte MODE_SIGN = 1;

  public static final byte MODE_VERIFY = 2;

  protected Signature() {}

  private byte algorithm;
  private byte messageDigestAlgorithm;
  private byte cipherAlgorithm;
  private byte paddingAlgorithm;
  private byte initialized;
  private byte mode;
  private short outputLength;
  private short messageLength;
  private Key key;
  private byte[] initialVector;
  private byte[] messageBuffer;
  private byte[] recoveryHash;
  private byte recoveryState;

  // The API CAP converter requires Java bodies; the ROM-mask build replaces
  // these factories with native dispatch before embedding the ROM image.
  public static final Signature getInstance(byte algorithm,
                                            boolean externalAccess)
      throws CryptoException {
    return null;
  }

  public static final Signature getInstance(byte messageDigestAlgorithm,
                                            byte cipherAlgorithm,
                                            byte paddingAlgorithm,
                                            boolean externalAccess)
      throws CryptoException {
    return null;
  }

  public abstract void init(Key theKey, byte theMode) throws CryptoException;

  public abstract void init(Key theKey, byte theMode, byte[] bArray, short bOff,
                            short bLen) throws CryptoException;

  public abstract void
  setInitialDigest(byte[] initialDigestBuf, short initialDigestOffset,
                   short initialDigestLength, byte[] digestedMsgLenBuf,
                   short digestedMsgLenOffset, short digestedMsgLenLength)
      throws CryptoException;

  public abstract byte getAlgorithm();

  public abstract byte getMessageDigestAlgorithm();

  public abstract byte getCipherAlgorithm();

  public abstract byte getPaddingAlgorithm();

  public abstract short getLength() throws CryptoException;

  public abstract void update(byte[] inBuff, short inOffset, short inLength)
      throws CryptoException;

  public abstract short sign(byte[] inBuff, short inOffset, short inLength,
                             byte[] sigBuff, short sigOffset)
      throws CryptoException;

  public abstract short signPreComputedHash(byte[] hashBuff, short hashOffset,
                                            short hashLength, byte[] sigBuff,
                                            short sigOffset)
      throws CryptoException;

  public abstract boolean verify(byte[] inBuff, short inOffset, short inLength,
                                 byte[] sigBuff, short sigOffset,
                                 short sigLength) throws CryptoException;

  public abstract boolean verifyPreComputedHash(
      byte[] hashBuff, short hashOffset, short hashLength, byte[] sigBuff,
      short sigOffset, short sigLength) throws CryptoException;

  public abstract short sign(byte[] inBuff, short inOffset, short inLength,
                             byte[] sigBuff, short sigOffset,
                             short[] recMsgLen, short recMsgLenOffset)
      throws CryptoException;

  public abstract short beginVerify(byte[] sigAndRecDataBuff,
                                    short buffOffset, short sigLength)
      throws CryptoException;

  public abstract boolean verify(byte[] inBuff, short inOffset,
                                  short inLength) throws CryptoException;

  public static final class OneShot extends Signature {
    public static final OneShot open(byte messageDigestAlgorithm,
                                     byte cipherAlgorithm,
                                     byte paddingAlgorithm)
        throws CryptoException {
      // JCRE-owned temporary instance in RAM; its state is never written to
      // persistent memory and is lost on reset or power loss.
      return (OneShot) RuntimeBridge.oneShotOpen(
          (byte) 2, messageDigestAlgorithm, cipherAlgorithm, paddingAlgorithm);
    }

    public void close() {
      RuntimeBridge.oneShotClose(this);
    }

    @Override
    public final void update(byte[] inBuff, short inOffset, short inLength)
        throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
    }

    @Override
    public void init(Key theKey, byte theMode) throws CryptoException {
      delegate().init(theKey, theMode);
    }

    @Override
    public void init(Key theKey, byte theMode, byte[] bArray, short bOff,
                     short bLen) throws CryptoException {
      delegate().init(theKey, theMode, bArray, bOff, bLen);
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
    public byte getMessageDigestAlgorithm() {
      return delegate().getMessageDigestAlgorithm();
    }

    @Override
    public byte getCipherAlgorithm() {
      return delegate().getCipherAlgorithm();
    }

    @Override
    public byte getPaddingAlgorithm() {
      return delegate().getPaddingAlgorithm();
    }

    @Override
    public short getLength() throws CryptoException {
      return delegate().getLength();
    }

    @Override
    public short sign(byte[] inBuff, short inOffset, short inLength,
                      byte[] sigBuff, short sigOffset) throws CryptoException {
      return delegate().sign(inBuff, inOffset, inLength, sigBuff, sigOffset);
    }

    @Override
    public short signPreComputedHash(byte[] hashBuff, short hashOff,
                                     short hashLength, byte[] sigBuff,
                                     short sigOffset) throws CryptoException {
      return delegate().signPreComputedHash(hashBuff, hashOff, hashLength, sigBuff,
          sigOffset);
    }

    @Override
    public boolean verify(byte[] inBuff, short inOffset, short inLength,
                          byte[] sigBuff, short sigOffset, short sigLength)
        throws CryptoException {
      return delegate().verify(inBuff, inOffset, inLength, sigBuff, sigOffset,
          sigLength);
    }

    @Override
    public boolean verifyPreComputedHash(byte[] hashBuff, short hashOff,
                                         short hashLength, byte[] sigBuff,
                                         short sigOffset, short sigLength)
        throws CryptoException {
      return delegate().verifyPreComputedHash(hashBuff, hashOff, hashLength, sigBuff,
          sigOffset, sigLength);
    }

    @Override
    public short beginVerify(byte[] sigAndRecDataBuff, short buffOffset,
                             short sigLength) throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
      return 0;
    }

    @Override
    public short sign(byte[] inBuff, short inOffset, short inLength,
                      byte[] sigBuff, short sigOffset, short[] recMsgLen,
                      short recMsgLenOffset) throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
      return 0;
    }

    @Override
    public boolean verify(byte[] inBuff, short inOffset, short inLength)
        throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
      return false;
    }

    private Signature delegate() {
      return (Signature) RuntimeBridge.oneShotDelegate(this);
    }
  }
}
