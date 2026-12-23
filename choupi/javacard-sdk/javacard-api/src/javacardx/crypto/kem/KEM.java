/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.crypto.kem;

import javacard.security.AlgorithmParameterSpec;
import javacard.security.CryptoException;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;
import javacard.security.SecretKey;

/**
 * Java Card 3.2 preview Key Encapsulation Mechanism factory.
 *
 * <p>Class, method and constant layout follow the SDK 26.1 preview export file
 * for {@code javacardx.crypto.kem}. Instances come from the native
 * {@link #getInstance(short, AlgorithmParameterSpec, short)}.</p>
 */
public abstract class KEM {
  public static final short ALG_DHKEM = 1;
  public static final short ALG_ML_KEM = 2;
  public static final short MODE_ENCAPSULATION = 1;
  public static final short MODE_DECAPSULATION = 2;
  public static final short MODE_EXPAND = 4096;

  public static interface Decapsulator {
    short decapsulate(PrivateKey privateKey, byte[] cipherText,
                      short cipherTextOffset, byte[] sharedSecret,
                      short sharedSecretOffset) throws CryptoException;

    short decapsulate(PrivateKey privateKey, byte[] cipherText,
                      short cipherTextOffset, SecretKey sharedSecret,
                      short from, short to) throws CryptoException;

    short sharedSecretSize();

    short cipherTextSize();
  }

  public static interface Encapsulator {
    short encapsulate(byte[] encKey, short encKeyOffset, short encKeyLength,
                      byte[] cipherText, short cipherTextOffset,
                      byte[] sharedSecret, short sharedSecretOffset)
        throws CryptoException;

    short encapsulate(byte[] encKey, short encKeyOffset, short encKeyLength,
                      byte[] cipherText, short cipherTextOffset,
                      SecretKey sharedSecret, short from, short to)
        throws CryptoException;

    short encapsulate(PublicKey publicKey, byte[] cipherText,
                      short cipherTextOffset, byte[] sharedSecret,
                      short sharedSecretOffset) throws CryptoException;

    short encapsulate(PublicKey publicKey, byte[] cipherText,
                      short cipherTextOffset, SecretKey sharedSecret,
                      short from, short to) throws CryptoException;

    short sharedSecretSize();

    short cipherTextSize();
  }

  KEM() {}

  // The API CAP converter requires Java bodies; the ROM-mask build replaces
  // this factory with native dispatch.
  public static KEM getInstance(short algorithm, AlgorithmParameterSpec params,
                                short mode) throws CryptoException {
    return null;
  }
}
