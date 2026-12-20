/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry1toN;

public interface BioMatcher {
  public static final short MINIMUM_SUCCESSFUL_MATCH_SCORE = (short)16384;
  public static final short MATCH_NEEDS_MORE_DATA = (short)-1;

  boolean isInitialized();

  public boolean isValidated();

  void reset();

  byte getTriesRemaining();

  byte getBioType();

  short getVersion(byte[] dest, short offset);

  short initMatch(byte[] candidate, short offset, short length)
      throws Bio1toNException;

  short match(byte[] candidate, short offset, short length)
      throws Bio1toNException;

  short getMaxNbOfBioTemplateData();

  short getIndexOfLastMatchingBioTemplateData();

  BioTemplateData getBioTemplateData(short index);
}
