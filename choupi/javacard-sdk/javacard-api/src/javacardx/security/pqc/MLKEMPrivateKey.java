/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.security.pqc;

import javacard.security.PrivateKey;

/** Java Card 3.2 preview: ML-KEM private key (seed or expanded). */
public interface MLKEMPrivateKey extends EncodableKey, PrivateKey {
  short getPublicKey(byte[] value, short offset);
}
