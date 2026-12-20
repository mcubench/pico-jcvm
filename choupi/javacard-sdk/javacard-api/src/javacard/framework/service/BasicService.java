/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

import pico.jcvm.runtime.RuntimeBridge;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.Util;

public class BasicService implements Service {
  public BasicService() {}

  public boolean processDataIn(APDU apdu) { return false; }

  public boolean processCommand(APDU apdu) { return false; }

  public boolean processDataOut(APDU apdu) { return false; }

  public short receiveInData(APDU apdu) throws ServiceException {
    byte state = apdu.getCurrentState();
    if (state != APDU.STATE_INITIAL && state != APDU.STATE_FULL_INCOMING) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_IN_COMMAND);
    }

    byte[] buffer = apdu.getBuffer();

    if ((short)(buffer[ISO7816.OFFSET_LC] & 0x00FF) >
        (short)((buffer.length - 5) & 0x00FF)) {
      ServiceException.throwIt(ServiceException.COMMAND_DATA_TOO_LONG);
    }

    if (state == APDU.STATE_INITIAL) {
      apdu.setIncomingAndReceive();
    }

    return (short)(buffer[ISO7816.OFFSET_LC] & 0x00FF);
  }

  public void setProcessed(APDU apdu) throws ServiceException {
    try {
      if (apdu.getCurrentState() < APDU.STATE_OUTGOING) {
        apdu.setOutgoing();
      }
    } catch (Exception e) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_OUT_COMMAND);
    }
  }

  public boolean isProcessed(APDU apdu) {
    return apdu.getCurrentState() >= APDU.STATE_OUTGOING;
  }

  public void setOutputLength(APDU apdu, short length) throws ServiceException {
    if (length < 0 || length > (short)(apdu.getBuffer().length - 5)) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }

    apdu.getBuffer()[(short)4] = (byte)length;
  }

  public short getOutputLength(APDU apdu) throws ServiceException {
    try {
      if (apdu.getCurrentState() < APDU.STATE_OUTGOING) {
        ServiceException.throwIt(ServiceException.CANNOT_ACCESS_OUT_COMMAND);
      }
      return (short)(apdu.getBuffer()[4] & (short)0x00FF);
    } catch (Exception e) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_OUT_COMMAND);
    }
    return 0;
  }

  public void setStatusWord(APDU apdu, short sw) {
    Util.setShort(apdu.getBuffer(), (short)2, sw);
  }

  public short getStatusWord(APDU apdu) throws ServiceException {
    try {
      if (apdu.getCurrentState() < APDU.STATE_OUTGOING) {
        ServiceException.throwIt(ServiceException.CANNOT_ACCESS_OUT_COMMAND);
      }
      return Util.getShort(apdu.getBuffer(), (short)2);
    } catch (Exception e) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_OUT_COMMAND);
    }
    return 0;
  }

  public boolean fail(APDU apdu, short sw) throws ServiceException {
    setProcessed(apdu);
    apdu.getBuffer()[(short)4] = (byte)0;
    Util.setShort(apdu.getBuffer(), (short)2, sw);
    return true;
  }

  public boolean succeed(APDU apdu) throws ServiceException {
    setProcessed(apdu);
    Util.setShort(apdu.getBuffer(), (short)2, (short)0x9000);
    return true;
  }

  public boolean succeedWithStatusWord(APDU apdu, short sw)
      throws ServiceException {
    setProcessed(apdu);
    Util.setShort(apdu.getBuffer(), (short)2, sw);
    return true;
  }

  public byte getCLA(APDU apdu) { return apdu.getBuffer()[ISO7816.OFFSET_CLA]; }

  public byte getINS(APDU apdu) { return apdu.getBuffer()[ISO7816.OFFSET_INS]; }

  public byte getP1(APDU apdu) throws ServiceException {
    byte state = apdu.getCurrentState();
    if (state != APDU.STATE_INITIAL && state != APDU.STATE_FULL_INCOMING) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_IN_COMMAND);
    }
    return apdu.getBuffer()[ISO7816.OFFSET_P1];
  }

  public byte getP2(APDU apdu) throws ServiceException {
    byte state = apdu.getCurrentState();
    if (state != APDU.STATE_INITIAL && state != APDU.STATE_FULL_INCOMING) {
      ServiceException.throwIt(ServiceException.CANNOT_ACCESS_IN_COMMAND);
    }
    return apdu.getBuffer()[ISO7816.OFFSET_P2];
  }

  public boolean selectingApplet() {
    RuntimeBridge n = new RuntimeBridge();
    return n.selectingApplet();
  }
}
