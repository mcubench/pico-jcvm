/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.crypto;

import pico.jcvm.runtime.RuntimeBridge;
import static javacardx.crypto.AEADCipher.ALG_AES_CCM;
import static javacardx.crypto.AEADCipher.ALG_AES_GCM;

import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.AESKey;
import javacard.security.DESKey;
public abstract class Cipher {
  private byte algorithm;
  private byte cipherAlgorithm;
  private byte paddingAlgorithm;
  private byte mode;
  private boolean privateOperation;
  private boolean initialized;
  private short bufferedLength;
  private short modulusLength;
  private byte[] keyData;
  private byte[] iv;
  private byte[] initialIv;
  private byte[] modulus;
  private byte[] exponent;
  private byte[] buffered;
  // The key given to init(); update/doFinal re-check that it is still
  // initialized (review #12 part 2: clearKey() must stop the Cipher).
  private Key key;

  public static final byte ALG_DES_CBC_NOPAD = 1;

  public static final byte ALG_DES_CBC_ISO9797_M1 = 2;

  public static final byte ALG_DES_CBC_ISO9797_M2 = 3;

  public static final byte ALG_DES_CBC_PKCS5 = 4;

  public static final byte ALG_DES_ECB_NOPAD = 5;

  public static final byte ALG_DES_ECB_ISO9797_M1 = 6;

  public static final byte ALG_DES_ECB_ISO9797_M2 = 7;

  public static final byte ALG_DES_ECB_PKCS5 = 8;

  public static final byte ALG_RSA_ISO14888 = 9;

  public static final byte ALG_RSA_PKCS1 = 10;

  public static final byte ALG_RSA_ISO9796 = 11;

  public static final byte ALG_RSA_NOPAD = 12;

  public static final byte ALG_AES_BLOCK_128_CBC_NOPAD = 13;

  public static final byte ALG_AES_BLOCK_128_ECB_NOPAD = 14;

  public static final byte ALG_RSA_PKCS1_OAEP = 15;

  public static final byte ALG_KOREAN_SEED_ECB_NOPAD = 16;

  public static final byte ALG_KOREAN_SEED_CBC_NOPAD = 17;

  public static final byte ALG_AES_BLOCK_192_CBC_NOPAD = 18;

  public static final byte ALG_AES_BLOCK_192_ECB_NOPAD = 19;

  public static final byte ALG_AES_BLOCK_256_CBC_NOPAD = 20;

  public static final byte ALG_AES_BLOCK_256_ECB_NOPAD = 21;

  public static final byte ALG_AES_CBC_ISO9797_M1 = 22;

  public static final byte ALG_AES_CBC_ISO9797_M2 = 23;

  public static final byte ALG_AES_CBC_PKCS5 = 24;

  public static final byte ALG_AES_ECB_ISO9797_M1 = 25;

  public static final byte ALG_AES_ECB_ISO9797_M2 = 26;

  public static final byte ALG_AES_ECB_PKCS5 = 27;

  public static final byte CIPHER_AES_CBC = 1;
  public static final byte CIPHER_AES_ECB = 2;
  public static final byte CIPHER_DES_CBC = 3;
  public static final byte CIPHER_DES_ECB = 4;
  public static final byte CIPHER_KOREAN_SEED_CBC = 5;
  public static final byte CIPHER_KOREAN_SEED_ECB = 6;
  public static final byte CIPHER_RSA = 7;

  public static final byte PAD_NULL = 0;

  public static final byte PAD_NOPAD = 1;

  public static final byte PAD_ISO9797_M1 = 2;

  public static final byte PAD_ISO9797_M2 = 3;

  public static final byte PAD_ISO9797_1_M1_ALG3 = 4;
  public static final byte PAD_ISO9797_1_M2_ALG3 = 5;

  public static final byte PAD_PKCS5 = 6;

  public static final byte PAD_PKCS1 = 7;

  public static final byte PAD_PKCS1_PSS = 8;

  public static final byte PAD_PKCS1_OAEP = 9;
  public static final byte PAD_PKCS1_OAEP_SHA224 = 13;

  public static final byte PAD_PKCS1_OAEP_SHA256 = 14;

  public static final byte PAD_PKCS1_OAEP_SHA384 = 15;

  public static final byte PAD_PKCS1_OAEP_SHA512 = 16;

  public static final byte PAD_PKCS1_OAEP_SHA3_224 = 17;

  public static final byte PAD_PKCS1_OAEP_SHA3_256 = 18;

  public static final byte PAD_PKCS1_OAEP_SHA3_384 = 19;

  public static final byte PAD_PKCS1_OAEP_SHA3_512 = 20;

  public static final byte PAD_ISO9796 = 10;

  public static final byte PAD_ISO9796_MR = 11;

  public static final byte PAD_RFC2409 = 12;

  public static final byte MODE_DECRYPT = 1;

  public static final byte MODE_ENCRYPT = 2;

  public static final byte ALG_AES_CTR = (byte)0xF0;

  protected Cipher() {}

  public static final Cipher getInstance(byte algorithm, boolean externalAccess)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    return null;
  }

  public static final Cipher getInstance(byte cipherAlgorithm,
                                         byte paddingAlgorithm,
                                         boolean externalAccess)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    return null;
  }

  public void init(Key theKey, byte theMode) throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
  }

  public void init(Key theKey, byte theMode, byte[] bArray, short bOff,
                   short bLen) throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
  }

  public byte getAlgorithm() { return 0; }

  public byte getCipherAlgorithm() { return 0; }

  public byte getPaddingAlgorithm() { return 0; }

  public short doFinal(byte[] inBuff, short inOffset, short inLength,
                       byte[] outBuff, short outOffset)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    return 0;
  }

  public short update(byte[] inBuff, short inOffset, short inLength,
                      byte[] outBuff, short outOffset)
      throws CryptoException {
    CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
    return 0;
  }

  public static final class OneShot extends Cipher {
    public static final OneShot open(byte cipherAlgorithm,
                                     byte paddingAlgorithm)
        throws CryptoException {
      // JCRE-owned temporary instance in RAM; its state is never written to
      // persistent memory and is lost on reset or power loss.
      return (OneShot) RuntimeBridge.oneShotOpen((byte) 1, cipherAlgorithm,
                                                        paddingAlgorithm, (byte) 0);
    }

    public void close() {
      RuntimeBridge.oneShotClose(this);
    }

    @Override
    public short update(byte[] inBuff, short inOffset, short inLength,
                        byte[] outBuff, short outOffset)
        throws CryptoException {
      CryptoException.throwIt(CryptoException.ILLEGAL_USE);
      return 0;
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
    public byte getAlgorithm() {
      return delegate().getAlgorithm();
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
    public short doFinal(byte[] inBuff, short inOffset, short inLength,
                         byte[] outBuff, short outOffset)
        throws CryptoException {
      return delegate().doFinal(inBuff, inOffset, inLength, outBuff, outOffset);
    }

    private Cipher delegate() {
      return (Cipher) RuntimeBridge.oneShotDelegate(this);
    }
  }
}
