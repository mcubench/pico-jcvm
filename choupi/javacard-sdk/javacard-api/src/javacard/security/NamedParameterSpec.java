/*
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.security;

/**
 * Java Card 3.2 named parameter specification (constants from the SDK 26.1
 * preview export file).
 *
 * <p>Instances are allocated by the native {@link #getInstance(short)}; it
 * accepts only the names whose algorithms this build implements and throws
 * {@code CryptoException.NO_SUCH_ALGORITHM} otherwise.</p>
 */
public class NamedParameterSpec implements AlgorithmParameterSpec {
  public static final short ML_KEM_512 = (short) 1281;
  public static final short ML_KEM_768 = (short) 1282;
  public static final short ML_KEM_1024 = (short) 1283;
  public static final short ML_DSA_44 = (short) 1793;
  public static final short ML_DSA_65 = (short) 1794;
  public static final short ML_DSA_87 = (short) 1795;
  /**
   * CHOUPI extension (pre-standard FIPS 206, not a Java Card assignment):
   * FN-DSA-512. Applets use {@code choupi.pqcext.FNDSAConsts} instead.
   */
  public static final short FN_DSA_512 = (short) 0x7E01;
  /** CHOUPI extension: FN-DSA-1024 (see {@link #FN_DSA_512}). */
  public static final short FN_DSA_1024 = (short) 0x7E02;
  public static final short ED25519 = (short) 257;
  public static final short ED448 = (short) 514;
  public static final short X25519 = (short) 259;
  public static final short X448 = (short) 516;
  public static final short FRP256V1 = (short) 1025;
  public static final short SM2 = (short) 768;
  public static final short SECP192R1 = (short) 4097;
  public static final short SECP224R1 = (short) 4098;
  public static final short SECP256R1 = (short) 4099;
  public static final short SECP384R1 = (short) 4100;
  public static final short SECP521R1 = (short) 4101;
  public static final short BRAINPOOLP192R1 = (short) 8195;
  public static final short BRAINPOOLP192T1 = (short) 8196;
  public static final short BRAINPOOLP224R1 = (short) 8197;
  public static final short BRAINPOOLP224T1 = (short) 8198;
  public static final short BRAINPOOLP256R1 = (short) 8199;
  public static final short BRAINPOOLP256T1 = (short) 8200;
  public static final short BRAINPOOLP320R1 = (short) 8201;
  public static final short BRAINPOOLP320T1 = (short) 8202;
  public static final short BRAINPOOLP384R1 = (short) 8203;
  public static final short BRAINPOOLP384T1 = (short) 8204;
  public static final short BRAINPOOLP512R1 = (short) 8205;
  public static final short BRAINPOOLP512T1 = (short) 8206;

  private short name;

  NamedParameterSpec() {}

  // The API CAP converter requires Java bodies; the ROM-mask build replaces
  // this factory with native dispatch.
  public static final NamedParameterSpec getInstance(short stdName)
      throws CryptoException {
    return null;
  }

  public final short getName() {
    return name;
  }
}
