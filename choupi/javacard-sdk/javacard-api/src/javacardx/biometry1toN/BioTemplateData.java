/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry1toN;

public interface BioTemplateData {
  byte getBioType();

  boolean isInitialized();

  short getPublicData(short publicOffset, byte[] dest, short destOffset,
                      short length) throws Bio1toNException;
}
