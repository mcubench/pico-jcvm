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

public final class JCSystem {
  private static final short API_VERSION = (short)(0x0305);

  public static final byte MEMORY_TYPE_PERSISTENT = 0;
  public static final byte MEMORY_TYPE_TRANSIENT_RESET = 1;
  public static final byte MEMORY_TYPE_TRANSIENT_DESELECT = 2;

  public static final byte ARRAY_TYPE_BOOLEAN = 1;
  public static final byte ARRAY_TYPE_BYTE = 2;
  public static final byte ARRAY_TYPE_SHORT = 3;
  public static final byte ARRAY_TYPE_INT = 4;
  public static final byte ARRAY_TYPE_OBJECT = 5;

  public static final byte NOT_A_TRANSIENT_OBJECT = 0;

  public static final byte CLEAR_ON_RESET = 1;

  public static final byte CLEAR_ON_DESELECT = 2;

  public static byte isTransient(Object theObj) {
    return RuntimeBridge.isTransient(theObj);
  }

  public static boolean[] makeTransientBooleanArray(short length, byte event)
      throws NegativeArraySizeException, SystemException {
    return RuntimeBridge.makeTransientBooleanArray(length, event);
  }

  public static byte[] makeTransientByteArray(short length, byte event)
      throws NegativeArraySizeException, SystemException {
    return RuntimeBridge.makeTransientByteArray(length, event);
  }

  public static short[] makeTransientShortArray(short length, byte event)
      throws NegativeArraySizeException, SystemException {
    return RuntimeBridge.makeTransientShortArray(length, event);
  }

  public static Object[] makeTransientObjectArray(short length, byte event)
      throws NegativeArraySizeException, SystemException {
    return RuntimeBridge.makeTransientObjectArray(length, event);
  }

  public static Object makeGlobalArray(byte type, short length) {
    return RuntimeBridge.makeGlobalArray(type, length);
  }

  public static short getVersion() { return API_VERSION; }

  public static AID getAID() { return RuntimeBridge.getAID(); }

  public static AID lookupAID(byte[] buffer, short offset, byte length) {
    return RuntimeBridge.lookupAID(buffer, offset, length);
  }

  public static void beginTransaction() throws TransactionException {
    byte status = RuntimeBridge.beginTransaction();
    if (status != 0) {
      TransactionException.throwIt(status == 1
                                       ? TransactionException.IN_PROGRESS
                                       : TransactionException.INTERNAL_FAILURE);
    }
  }

  public static void abortTransaction() throws TransactionException {
    byte status = RuntimeBridge.abortTransaction();
    if (status != 0) {
      TransactionException.throwIt(status == 1
                                       ? TransactionException.NOT_IN_PROGRESS
                                       : TransactionException.INTERNAL_FAILURE);
    }
  }

  public static void commitTransaction() throws TransactionException {
    byte status = RuntimeBridge.commitTransaction();
    if (status != 0) {
      TransactionException.throwIt(status == 1
                                       ? TransactionException.NOT_IN_PROGRESS
                                       : TransactionException.INTERNAL_FAILURE);
    }
  }

  public static byte getTransactionDepth() {
    return RuntimeBridge.getTransactionDepth();
  }

  public static short getUnusedCommitCapacity() {
    return RuntimeBridge.getUnusedCommitCapacity();
  }

  public static short getMaxCommitCapacity() {
    return RuntimeBridge.getMaxCommitCapacity();
  }

  public static AID getPreviousContextAID() {
    return RuntimeBridge.getPreviousContextAID();
  }

  public static short getAvailableMemory(byte memoryType) {
    return RuntimeBridge.getAvailableMemory(memoryType);
  }

  public static void getAvailableMemory(short[] buffer, short offset,
                                        byte memoryType)
      throws SystemException {
    if (buffer == null) {
      throw new NullPointerException();
    }
    if (offset < 0 || offset > buffer.length - 2) {
      throw new ArrayIndexOutOfBoundsException();
    }
    if (memoryType < MEMORY_TYPE_PERSISTENT ||
        memoryType > MEMORY_TYPE_TRANSIENT_DESELECT) {
      SystemException.throwIt(SystemException.ILLEGAL_VALUE);
    }
    RuntimeBridge.getAvailableMemory(buffer, offset, memoryType);
  }

  public static Shareable getAppletShareableInterfaceObject(AID serverAID,
                                                            byte parameter) {
    return RuntimeBridge.getAppletShareableInterfaceObject(serverAID,
                                                                  parameter);
  }

  public static boolean isObjectDeletionSupported() {
    return RuntimeBridge.isObjectDeletionSupported();
  }

  public static void requestObjectDeletion() throws SystemException {
    RuntimeBridge.requestObjectDeletion();
  }

  public static byte getAssignedChannel() {
    return RuntimeBridge.getAssignedChannel();
  }

  public static boolean isAppletActive(AID theApplet) {
    return RuntimeBridge.isAppletActive(theApplet);
  }
}
