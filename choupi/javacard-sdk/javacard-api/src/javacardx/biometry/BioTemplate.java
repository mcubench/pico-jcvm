/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry;

public interface BioTemplate {
  public static final short MINIMUM_SUCCESSFUL_MATCH_SCORE = (short)16384;
  public static final short MATCH_NEEDS_MORE_DATA = (short)-1;

  public boolean isInitialized();

  public boolean isValidated();

  public void reset();

  public byte getTriesRemaining();

  public byte getBioType();

  public short getVersion(byte[] dest, short offset);

  public short getPublicTemplateData(short publicOffset, byte[] dest,
                                     short destOffset, short length)
      throws BioException;

  public short initMatch(byte[] candidate, short offset, short length)
      throws BioException;

  public short match(byte[] candidate, short offset, short length)
      throws BioException;
}
