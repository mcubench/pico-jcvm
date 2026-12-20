/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.external;

public interface MemoryAccess {
  public boolean writeData(byte[] src, short src_off, short src_blen,
                           byte[] auth_key, short auth_key_off,
                           short auth_key_blen, short other_sector,
                           short other_block) throws ExternalException;

  public short readData(byte[] dest, short dest_off, byte[] auth_key,
                        short auth_key_off, short auth_key_blen,
                        short other_sector, short other_block, short other_len)
      throws ExternalException;
}
