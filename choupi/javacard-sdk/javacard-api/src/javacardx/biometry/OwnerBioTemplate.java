/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry;

public interface OwnerBioTemplate extends BioTemplate {
  public void init(byte[] bArray, short offset, short length)
      throws BioException;

  public void update(byte[] bArray, short offset, short length)
      throws BioException;

  public void doFinal() throws BioException;

  public void resetUnblockAndSetTryLimit(byte newTryLimit) throws BioException;
}
