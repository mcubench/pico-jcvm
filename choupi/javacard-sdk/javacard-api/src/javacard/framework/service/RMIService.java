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
import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.CardException;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.PINException;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;
import javacard.framework.UserException;
import javacard.framework.Util;
import pico.jcvm.runtime.RuntimeBridge;

public class RMIService extends BasicService implements RemoteService {
  private final Remote initialObject;
  private final byte[] referenceBuffer;
  private byte invokeInstructionByte;
  private byte nextInvokeInstructionByte;
  private boolean referenceWithInterfaces;

  public static final byte DEFAULT_RMI_INVOKE_INSTRUCTION = 0x38;

  public RMIService(Remote initialObject) throws NullPointerException {
    if (initialObject == null) {
      throw new NullPointerException();
    }
    this.initialObject = initialObject;
    referenceBuffer = JCSystem.makeTransientByteArray((short)255,
        JCSystem.CLEAR_ON_DESELECT);
    invokeInstructionByte = DEFAULT_RMI_INVOKE_INSTRUCTION;
    nextInvokeInstructionByte = DEFAULT_RMI_INVOKE_INSTRUCTION;
  }

  public void setInvokeInstructionByte(byte ins) {
    nextInvokeInstructionByte = ins;
  }

  Remote getInitialObject() {
    return initialObject;
  }

  byte getInvokeInstructionByte() {
    return invokeInstructionByte;
  }

  boolean beginSelectionSession() {
    invokeInstructionByte = nextInvokeInstructionByte;
    if (!RuntimeBridge.retainRemoteObjectForSession(initialObject)) {
      // The VM rebuilds the applet object graph when restoring an installed
      // applet. CardRemoteObject's transient export registry is not part of
      // that graph, so restore the service's initial reference on first use.
      RuntimeBridge.exportRemoteObject(initialObject);
    }
    return RuntimeBridge.retainRemoteObjectForSession(initialObject);
  }

  public boolean processCommand(APDU apdu) {
    byte[] buffer = apdu.getBuffer();
    if ((buffer[(short)0] & (byte)0x80) != 0 &&
        (buffer[(short)1] & (byte)0xff) ==
            (invokeInstructionByte & (byte)0xff) &&
        (buffer[(short)2] & (byte)0xff) == (byte)0x02 &&
        (buffer[(short)3] & (byte)0xff) == (byte)0x02) {
      byte state = apdu.getCurrentState();
      if (state != APDU.STATE_INITIAL && state != APDU.STATE_FULL_INCOMING) {
        ServiceException.throwIt(ServiceException.CANNOT_ACCESS_IN_COMMAND);
      }
      short incomingLength = receiveInData(apdu);
      short responseLength = RuntimeBridge.processRemoteInvoke(
          buffer, incomingLength, referenceWithInterfaces);
      if (responseLength < 1 ||
          responseLength > (short)(buffer.length - 5)) {
        buffer[(short)5] = (byte)0x99;
        buffer[(short)6] = (byte)0x00;
        buffer[(short)7] = (byte)0x04;
        responseLength = 3;
      }
      setOutputLength(apdu, responseLength);
      succeed(apdu);
      return true;
    }
    if ((buffer[(short)1] & (byte)0xff) != (byte)0xa4 ||
        (buffer[(short)2] & (byte)0xff) != (byte)0x04 ||
        (buffer[(short)3] & (byte)0xef) != 0 ||
        !RuntimeBridge.isAppletSelecting()) {
      return false;
    }

    byte state = apdu.getCurrentState();
    if (state != APDU.STATE_INITIAL && state != APDU.STATE_FULL_INCOMING) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_IN_COMMAND);
    }
    if (receiveInData(apdu) == 0) {
      return false;
    }

    referenceWithInterfaces = (buffer[(short)3] & (byte)0x10) != 0;
    beginSelectionSession();
    short objectId = RuntimeBridge.getRemoteObjectId(initialObject);
    short descriptorLength = 0;
    byte referenceTag = (byte)0x81;
    short referenceLength = 3;
    if (objectId >= 0) {
      descriptorLength = RuntimeBridge.encodeRemoteReference(
          initialObject, referenceWithInterfaces, referenceBuffer);
      if (descriptorLength > 0) {
        referenceLength = (short)(descriptorLength + 1);
      } else {
        referenceTag = (byte)0x99;
        referenceBuffer[(short)0] = (byte)0xff;
        referenceBuffer[(short)1] = (byte)0xff;
      }
    } else {
      referenceBuffer[(short)0] = (byte)0xff;
      referenceBuffer[(short)1] = (byte)0xff;
    }

    short jcRmiLength = (short)(3 + referenceLength);
    short applicationLength = (short)(jcRmiLength + 2);
    short fciLength = (short)(applicationLength + 2);
    short responseLength = (short)(fciLength + 2);
    if (responseLength > (short)(buffer.length - 5)) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }
    buffer[(short)5] = (byte)0x6f;
    buffer[(short)6] = (byte)fciLength;
    buffer[(short)7] = (byte)0x6e;
    buffer[(short)8] = (byte)applicationLength;
    buffer[(short)9] = (byte)0x5e;
    buffer[(short)10] = (byte)jcRmiLength;
    buffer[(short)11] = (byte)0x02;
    buffer[(short)12] = (byte)0x02;
    buffer[(short)13] = invokeInstructionByte;
    buffer[(short)14] = referenceTag;
    if (descriptorLength > 0 && objectId >= 0) {
      Util.arrayCopyNonAtomic(referenceBuffer, (short)0, buffer, (short)15,
          descriptorLength);
    } else {
      buffer[(short)15] = referenceBuffer[(short)0];
      buffer[(short)16] = referenceBuffer[(short)1];
    }
    setOutputLength(apdu, responseLength);
    succeed(apdu);
    return true;
  }
}
