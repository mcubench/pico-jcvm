/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework;

import pico.jcvm.runtime.RuntimeBridge;

public class SensitiveArrays {
  public static void assertIntegrity(Object obj) {
    RuntimeBridge.assertIntegrity(obj);
  }

  public static boolean isIntegritySensitive(Object obj) {
    return RuntimeBridge.isIntegritySensitive(obj);
  }

  public static boolean isIntegritySensitiveArraysSupported() {
    return RuntimeBridge.isIntegritySensitiveArraysSupported();
  }

  public static Object makeIntegritySensitiveArray(byte type, byte memory,
                                                   short length) {
    return RuntimeBridge.makeIntegritySensitiveArray(type, memory,
                                                            length);
  }

  public static short clearArray(Object obj) throws TransactionException {
    return RuntimeBridge.clearArray(obj);
  }
}
