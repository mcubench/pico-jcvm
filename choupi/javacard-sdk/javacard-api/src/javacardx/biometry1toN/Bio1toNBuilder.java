/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.biometry1toN;

public class Bio1toNBuilder {
  public static final byte FACIAL_FEATURE = (byte)1;

  public static final byte VOICE_PRINT = (byte)2;
  public static final byte FINGERPRINT = (byte)3;
  public static final byte IRIS_SCAN = (byte)4;
  public static final byte RETINA_SCAN = (byte)5;
  public static final byte HAND_GEOMETRY = (byte)6;
  public static final byte SIGNATURE = (byte)7;
  public static final byte KEYSTROKES = (byte)8;
  public static final byte LIP_MOVEMENT = (byte)9;
  public static final byte THERMAL_FACE = (byte)10;
  public static final byte THERMAL_HAND = (byte)11;
  public static final byte GAIT_STYLE = (byte)12;
  public static final byte BODY_ODOR = (byte)13;
  public static final byte DNA_SCAN = (byte)14;
  public static final byte EAR_GEOMETRY = (byte)15;
  public static final byte FINGER_GEOMETRY = (byte)16;
  public static final byte PALM_GEOMETRY = (byte)17;
  public static final byte VEIN_PATTERN = (byte)18;

  public static final byte PASSWORD = (byte)31;

  public static final byte DEFAULT_INITPARAM = (byte)0;

  public static OwnerBioMatcher buildBioMatcher(short maxNbOfBioTemplateData,
                                                byte bioType, byte tryLimit)
      throws Bio1toNException {
    return buildBioMatcher(maxNbOfBioTemplateData, bioType, tryLimit, null,
                           DEFAULT_INITPARAM);
  }

  public static OwnerBioMatcher buildBioMatcher(short maxNbOfBioTemplateData,
                                                byte bioType, byte tryLimit,
                                                byte[] RID, byte initParam)
      throws Bio1toNException {
    if (maxNbOfBioTemplateData < 1 || tryLimit < 1) {
      Bio1toNException.throwIt(Bio1toNException.ILLEGAL_VALUE);
    }

    switch (bioType) {
    default:
      Bio1toNException.throwIt(Bio1toNException.UNSUPPORTED_BIO_TYPE);
    }
    return null;
  }

  public static OwnerBioTemplateData buildBioTemplateData(byte bioType)
      throws Bio1toNException {
    return Bio1toNBuilder.buildBioTemplateData(bioType, null);
  }

  public static OwnerBioTemplateData buildBioTemplateData(byte bioType,
                                                          byte[] RID)
      throws Bio1toNException {
    switch (bioType) {
    default:
      Bio1toNException.throwIt(Bio1toNException.UNSUPPORTED_BIO_TYPE);
    }
    return null;
  }
}
