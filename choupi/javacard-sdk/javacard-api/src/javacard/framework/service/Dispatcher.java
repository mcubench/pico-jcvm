/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacard.framework.service;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

public class Dispatcher {
  private Service[] services;
  private byte[] servicePhases;
  private short numServices;

  public static final byte PROCESS_NONE = (byte)0;

  public static final byte PROCESS_INPUT_DATA = (byte)1;

  public static final byte PROCESS_COMMAND = (byte)2;

  public static final byte PROCESS_OUTPUT_DATA = (byte)3;

  public Dispatcher(short maxServices) throws ServiceException {
    if (maxServices < 0) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }
    services = new Service[maxServices];
    servicePhases = new byte[maxServices];
    numServices = 0;
  }

  public void addService(Service service, byte phase) throws ServiceException {
    if (phase < PROCESS_INPUT_DATA || phase > PROCESS_OUTPUT_DATA ||
        service == null) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }

    for (short i = 0; i < numServices; i++) {
      if (services[(short)i] == service &&
          servicePhases[(short)i] == phase) {
        return;
      }
    }

    if (numServices >= services.length) {
      ServiceException.throwIt(ServiceException.DISPATCH_TABLE_FULL);
    }

    boolean ownTransaction = JCSystem.getTransactionDepth() == 0;
    if (ownTransaction) {
      JCSystem.beginTransaction();
    }
    servicePhases[(short)numServices] = phase;
    services[(short)numServices] = service;
    numServices++;
    if (ownTransaction) {
      JCSystem.commitTransaction();
    }
  }

  public void removeService(Service service, byte phase)
      throws ServiceException {
    if (service == null || phase < PROCESS_INPUT_DATA ||
        phase > PROCESS_OUTPUT_DATA) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }

    for (short i = 0; i < numServices; i++) {
      if (services[(short)i] == service &&
          servicePhases[(short)i] == phase) {
        boolean ownTransaction = JCSystem.getTransactionDepth() == 0;
        if (ownTransaction) {
          JCSystem.beginTransaction();
        }
        for (short j = i; j < numServices - 1; j++) {
          services[(short)j] = services[(short)(j + 1)];
          servicePhases[(short)j] = servicePhases[(short)(j + 1)];
        }
        numServices--;
        services[(short)numServices] = null;
        servicePhases[(short)numServices] = 0;
        if (ownTransaction) {
          JCSystem.commitTransaction();
        }
        return;
      }
    }
  }

  public Exception dispatch(APDU command, byte phase) throws ServiceException {
    if (phase < PROCESS_INPUT_DATA || phase > PROCESS_OUTPUT_DATA) {
      ServiceException.throwIt(ServiceException.ILLEGAL_PARAM);
    }

    byte[] buffer = command.getBuffer();
    try {
      if (phase <= PROCESS_INPUT_DATA) {
        for (short i = 0; i < numServices; i++) {
          if (servicePhases[(short)i] == PROCESS_INPUT_DATA &&
              services[(short)i].processDataIn(command)) {
            break;
          }
        }
      }

      if (phase <= PROCESS_COMMAND) {
        for (short i = 0; i < numServices; i++) {
          if (servicePhases[(short)i] == PROCESS_COMMAND &&
              services[(short)i].processCommand(command)) {
            break;
          }
        }
      }

      if (command.getCurrentState() < APDU.STATE_OUTGOING) {
        return null;
      }

      for (short i = 0; i < numServices; i++) {
        if (servicePhases[(short)i] == PROCESS_OUTPUT_DATA &&
            services[(short)i].processDataOut(command)) {
          break;
        }
      }

      short length = (short)(buffer[(short)4] & 0x00FF);
      command.setOutgoingLength(length);
      command.sendBytes((short)5, length);
      ISOException.throwIt(Util.getShort(buffer, (short)2));
      return null;
    } catch (Exception e) {
      return e;
    }
  }

  public void process(APDU command) throws ISOException {
    Exception e = dispatch(command, PROCESS_INPUT_DATA);

    if (e == null) {
      ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    } else if (e instanceof ISOException) {
      short statusWord = ((ISOException)e).getReason();
      if (statusWord == ISO7816.SW_NO_ERROR) {
        return;
      }
      ISOException.throwIt(statusWord);
    } else {
      ISOException.throwIt(ISO7816.SW_UNKNOWN);
    }
  }
}
