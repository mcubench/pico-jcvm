/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

import java.rmi.Remote;
import pico.jcvm.runtime.RuntimeBridge;
import javacard.framework.SystemException;

public class CardRemoteObject extends Object implements java.rmi.Remote {
  public CardRemoteObject() { export(this); }

  public static void export(Remote obj) throws SecurityException {
    RuntimeBridge.exportRemoteObject(obj);
  }

  public static void unexport(Remote obj) throws SecurityException {
    RuntimeBridge.unexportRemoteObject(obj);
  }
}
