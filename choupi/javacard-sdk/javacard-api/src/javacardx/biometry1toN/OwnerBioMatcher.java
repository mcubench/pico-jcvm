/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry1toN;

public interface OwnerBioMatcher extends BioMatcher {
  void putBioTemplateData(short index, BioTemplateData templateData)
      throws Bio1toNException, SecurityException;

  void resetUnblockAndSetTryLimit(byte newTryLimit) throws Bio1toNException;

  @Override short getIndexOfLastMatchingBioTemplateData();

  @Override OwnerBioTemplateData getBioTemplateData(short index);
}
