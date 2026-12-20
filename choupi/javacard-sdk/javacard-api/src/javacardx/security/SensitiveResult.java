/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.security;

import pico.jcvm.runtime.RuntimeBridge;

public final class SensitiveResult {
  public static void assertEquals(Object obj) throws SecurityException {
    RuntimeBridge.assertSensitiveResultObject(obj);
  }

  public static void assertTrue() throws SecurityException {
    RuntimeBridge.assertSensitiveResultBoolean(true);
  }

  public static void assertFalse() throws SecurityException {
    RuntimeBridge.assertSensitiveResultBoolean(false);
  }

  public static void assertNegative() throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort((short)0, (byte)2);
  }

  public static void assertPositive() throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort((short)0, (byte)1);
  }

  public static void assertZero() throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort((short)0, (byte)0);
  }

  public static void assertEquals(short val) throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort(val, (byte)0);
  }

  public static void assertGreaterThan(short val) throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort(val, (byte)1);
  }

  public static void assertLessThan(short val) throws SecurityException {
    RuntimeBridge.assertSensitiveResultShort(val, (byte)2);
  }

  public static void reset() {
    RuntimeBridge.resetSensitiveResult();
  }
}
