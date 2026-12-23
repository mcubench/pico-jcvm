/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.security.pqc;

import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.NamedParameterSpec;

/** Java Card 3.2 preview: PQC key with a primary encoding (layout per SDK 26.1). */
public interface EncodableKey extends Key {
  NamedParameterSpec getParams();

  short getEncodingLength();

  short getEncoded(byte[] value, short offset);

  void setEncoded(byte[] value, short offset, short length)
      throws CryptoException;
}
