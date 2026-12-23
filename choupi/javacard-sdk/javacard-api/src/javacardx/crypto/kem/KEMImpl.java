/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.crypto.kem;

import javacard.security.CryptoException;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;
import javacard.security.SecretKey;

/**
 * VM-owned KEM state shared by the mode-specific instance classes.
 *
 * <p>Allocated by the native KEM factory; every method is replaced by a
 * native entry point. The subclasses only select which of the
 * {@code Encapsulator} / {@code Decapsulator} interfaces an instance
 * implements, so casts behave as the specification requires.</p>
 */
public abstract class KEMImpl extends KEM {
  private short algorithm;
  private short parameterSet;
  private short mode;

  KEMImpl() {}

  public short decapsulate(PrivateKey privateKey, byte[] cipherText,
                           short cipherTextOffset, byte[] sharedSecret,
                           short sharedSecretOffset) throws CryptoException {
    return 0;
  }

  public short decapsulate(PrivateKey privateKey, byte[] cipherText,
                           short cipherTextOffset, SecretKey sharedSecret,
                           short from, short to) throws CryptoException {
    return 0;
  }

  public short encapsulate(byte[] encKey, short encKeyOffset,
                           short encKeyLength, byte[] cipherText,
                           short cipherTextOffset, byte[] sharedSecret,
                           short sharedSecretOffset) throws CryptoException {
    return 0;
  }

  public short encapsulate(byte[] encKey, short encKeyOffset,
                           short encKeyLength, byte[] cipherText,
                           short cipherTextOffset, SecretKey sharedSecret,
                           short from, short to) throws CryptoException {
    return 0;
  }

  public short encapsulate(PublicKey publicKey, byte[] cipherText,
                           short cipherTextOffset, byte[] sharedSecret,
                           short sharedSecretOffset) throws CryptoException {
    return 0;
  }

  public short encapsulate(PublicKey publicKey, byte[] cipherText,
                           short cipherTextOffset, SecretKey sharedSecret,
                           short from, short to) throws CryptoException {
    return 0;
  }

  public short sharedSecretSize() {
    return 0;
  }

  public short cipherTextSize() {
    return 0;
  }
}
