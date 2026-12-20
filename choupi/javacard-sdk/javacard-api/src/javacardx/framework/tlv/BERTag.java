/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.framework.tlv;

public abstract class BERTag {
  public static final byte BER_TAG_CLASS_MASK_UNIVERSAL = (byte)0;

  public static final byte BER_TAG_CLASS_MASK_APPLICATION = (byte)1;

  public static final byte BER_TAG_CLASS_MASK_CONTEXT_SPECIFIC = (byte)2;

  public static final byte BER_TAG_CLASS_MASK_PRIVATE = (byte)3;

  public static final boolean BER_TAG_TYPE_CONSTRUCTED = true;

  public static final boolean BER_TAG_TYPE_PRIMITIVE = false;

  protected BERTag() {}

  public abstract void init(byte[] bArray, short bOff) throws TLVException;

  public static BERTag getInstance(byte[] bArray, short bOff)
      throws TLVException {
    return null;
  }

  public byte size() throws TLVException {
    return 0;
  }

  public short toBytes(byte[] outBuf, short bOffset) throws TLVException {
    return 0;
  }

  public short tagNumber() throws TLVException {
    return 0;
  }

  public boolean isConstructed() {
    return false;
  }

  public byte tagClass() {
    return 0;
  }

  public boolean equals(BERTag otherTag) {
    return false;
  }

  @Override
  public boolean equals(Object otherTag) {
    return false;
  }

  public static short toBytes(short tagClass, boolean isConstructed,
                              short tagNumber, byte[] outArray, short bOff) {
    return 0;
  }

  public static byte size(byte[] berTagArray, short bOff) throws TLVException {
    return 0;
  }

  public static short tagNumber(byte[] berTagArray, short bOff)
      throws TLVException {
    return 0;
  }

  public static boolean isConstructed(byte[] berTagArray, short bOff) {
    return false;
  }

  public static byte tagClass(byte[] berTagArray, short bOff) {
    return 0;
  }

  public static boolean verifyFormat(byte[] berTagArray, short bOff) {
    return false;
  }
}
