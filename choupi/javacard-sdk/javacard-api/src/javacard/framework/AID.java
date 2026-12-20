/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

import javacardx.security.SensitiveResult;
import pico.jcvm.runtime.RuntimeBridge;

public class AID {
  byte[] aid;

  public AID(byte[] bArray, short offset, byte length)
      throws SystemException, NullPointerException,
             ArrayIndexOutOfBoundsException, SecurityException {
    if (length < 5 || length > 16) {
      SystemException.throwIt(SystemException.ILLEGAL_VALUE);
    }
    aid = new byte[length];
    Util.arrayCopy(bArray, offset, aid, (short)0, length);
  }

  public final byte getBytes(byte[] dest, short offset)
      throws NullPointerException, ArrayIndexOutOfBoundsException,
             SecurityException {
    Util.arrayCopy(aid, (short)0, dest, offset, (short)aid.length);
    return (byte)aid.length;
  }

  public final boolean equals(Object anObject) throws SecurityException {
    RuntimeBridge.resetSensitiveResult();

    byte anAID[] = new byte[16];

    if (anObject == null) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }

    if (!(anObject instanceof AID)) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }

    byte aidLength = ((AID)anObject).getBytes(anAID, (byte)0);

    if (aidLength == (short)-1 || aidLength != aid.length) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }

    boolean res = false;
    if (Util.arrayCompare(anAID, (short)0, aid, (short)0, (short)aid.length) ==
        0) {
      res = true;
    }

    RuntimeBridge.setSensitiveResultBoolean(res);

    return res;
  }

  public final boolean equals(byte[] bArray, short offset, byte length)
      throws ArrayIndexOutOfBoundsException, SecurityException {
    RuntimeBridge.resetSensitiveResult();

    if (bArray == null) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }
    boolean res = false;
    if ((length == aid.length) &&
        (Util.arrayCompare(bArray, offset, aid, (short)0, length) == 0)) {
      res = true;
    }

    RuntimeBridge.setSensitiveResultBoolean(res);

    return res;
  }

  public final boolean partialEquals(byte[] bArray, short offset, byte length)
      throws ArrayIndexOutOfBoundsException, SecurityException {
    RuntimeBridge.resetSensitiveResult();

    if (bArray == null) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }
    if (length > aid.length) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }

    boolean res = false;
    if (Util.arrayCompare(bArray, offset, aid, (short)0, length) == 0) {
      res = true;
    }

    RuntimeBridge.setSensitiveResultBoolean(res);

    return res;
  }

  public final boolean RIDEquals(AID otherAID) throws SecurityException {
    RuntimeBridge.resetSensitiveResult();

    byte anAID[] = new byte[16];

    if (otherAID == null) {
      RuntimeBridge.setSensitiveResultBoolean(false);
      return false;
    }

    byte aidLength = (otherAID).getBytes(anAID, (byte)0);

    if (aidLength != (short)-1 &&
        Util.arrayCompare(aid, (short)0, anAID, (short)0, (short)5) == 0) {
      RuntimeBridge.setSensitiveResultBoolean(true);
      return true;
    }

    RuntimeBridge.setSensitiveResultBoolean(false);
    return false;
  }

  public final byte getPartialBytes(short aidOffset, byte[] dest, short oOffset,
                                    byte oLength)
      throws NullPointerException, ArrayIndexOutOfBoundsException,
             SecurityException {
    short len = oLength;
    if (oLength == (short)0) {
      len = (short)(aid.length - aidOffset);
    }
    Util.arrayCopy(aid, aidOffset, dest, oOffset, len);
    return (byte)len;
  }
}
