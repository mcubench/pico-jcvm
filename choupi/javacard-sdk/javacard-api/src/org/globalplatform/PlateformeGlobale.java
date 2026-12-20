/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

/*-
 * #%L
 * Java Card API
 * %%
 * Copyright (C) 2020 National Cybersecurity Agency of France (ANSSI)
 * %%
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 * #L%
 */

import javacard.framework.*;

public class PlateformeGlobale {
  public static final byte MAX_ELF = 6;

  public static final byte MAX_EM_PER_ELF = 4;

  public static final byte MAX_INSTANCES_PER_EM = 3;

  public static final byte MAX_GLOBAL_SERVICES_PER_INSTANCE = 10;

  public static final byte MAX_CHILD_PER_INSTANCE = 8;

  public static final byte MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES = 32;

  public static final byte[] bGP_AID = {(byte)0xA0, (byte)0x00, (byte)0x00,
                                        (byte)0xA5, (byte)0x51, (byte)0x01}; //

  private entity_file[] entity_registry;
  private UniquelyRegistered[] uniquesServiceNames;
  private static PlateformeGlobale singleton = null;

  private PlateformeGlobale() {
    entity_file.OPEN = this;
    entity_registry =
        new entity_file[MAX_ELF * MAX_EM_PER_ELF * MAX_INSTANCES_PER_EM];
    uniquesServiceNames =
        new UniquelyRegistered[MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES];

    for (short index = 0; index < entity_registry.length; index++) {
      entity_registry[index] = new entity_file();
    }
    for (short index = 0; index < uniquesServiceNames.length; index++) {
      uniquesServiceNames[index] = new UniquelyRegistered();
    }

    entity_registry[0].AID =
        new byte[] {(byte)0xA0, (byte)0x00, (byte)0x00, (byte)0xA5,
                    (byte)0x51, (byte)0x01};
    entity_registry[0].LifeCycleState = entity_file.CARD_OP_READY;
    entity_registry[0].PreviousLifeCycleState = entity_file.CARD_OP_READY;
    entity_registry[0].parent_security_domain_AID = new byte[] {
        (byte)0xA0, (byte)0x00, (byte)0x00, (byte)0xA5, (byte)0x51, (byte)0x01};
    entity_registry[0].privileges =
        new byte[] {(byte)0xFF, (byte)0xFF, (byte)0xFF};
    entity_registry[0].implicit_selection_parameter =
        0x00;
    entity_registry[0].current_nb_of_EM = -1;
    entity_registry[0].current_nb_of_instances = -1;
    entity_registry[0].is_ELF = false;
    entity_registry[0].is_EM = false;
    entity_registry[0].is_instance = true;
  }

  public static PlateformeGlobale getInstance() {
    if (singleton == null) {
      singleton = new PlateformeGlobale();
    }
    return singleton;
  }

  private class UniquelyRegistered {
    short indexOfEntity = -1;
    short serviceName = (short)0xFFFF;
  }

  private class command_APDU {
    byte CLA;
    byte INS;
    byte P1;
    byte P2;
    int Lc;
    byte[] data;
    int Le;
    boolean Lc_presence = false;
    boolean Le_presence = false;
  }

  private class response_APDU {
    byte[] data;
    byte SW1;
    byte SW2;
  }

  short find_by_AID(AID AID_requested) {
    for (short i = 0; i < (MAX_ELF * MAX_EM_PER_ELF * MAX_INSTANCES_PER_EM);
         i++) {
      if (AID_requested.equals(entity_registry[i].AID, (short)0,
                               (byte)entity_registry[i].AID.length)) {
        return i;
      }
    }
    return -1;
  }

  entity_file get_by_index(short index) {
    if (index < 0 || index >= MAX_ELF * MAX_EM_PER_ELF * MAX_INSTANCES_PER_EM) {
      return null;
    } else {
      return entity_registry[index];
    }
  }

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    return entity_registry[find_by_AID(clientAID)];
  }

  byte get_CardLifeCycleState() { return entity_registry[0].LifeCycleState; }

  boolean isRegistered(short serviceName, short index) {
    if (index < 0 ||
        index >= MAX_ELF * MAX_EM_PER_ELF *
                     MAX_INSTANCES_PER_EM)
    {
      for (short i = 0; i < MAX_ELF * MAX_EM_PER_ELF * MAX_INSTANCES_PER_EM;
           i++)
      {
        if (entity_registry[i].is_instance)
        {
          for (short j = 0;
               j < PlateformeGlobale.MAX_GLOBAL_SERVICES_PER_INSTANCE * 2;
               j = (short)(j + 2)) {
            if (Util.getShort(entity_registry[i].global_services, j) ==
                serviceName) {
              return true;
            }
          }
        }
      }
    } else
    {
      if (get_by_index(index).is_instance) {
        for (short i = 0;
             i < PlateformeGlobale.MAX_GLOBAL_SERVICES_PER_INSTANCE * 2;
             i = (short)(i + 2)) {
          if (Util.getShort(get_by_index(index).global_services, i) ==
              serviceName) {
            return true;
          }
        }
      }
    }
    return false;
  }

  boolean addUniquelyRegisteredServiceName(short indexOfApplication,
                                           short serviceName) {
    short i;
    for (i = 0; (i < MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES) &&
                (uniquesServiceNames[i].indexOfEntity != -1);
         i++) {
    }
    if (i ==
        MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES)
    {
      return false;
    }

    uniquesServiceNames[i].indexOfEntity = indexOfApplication;
    uniquesServiceNames[i].serviceName = serviceName;
    return true;
  }

  boolean removeUniquelyRegisteredServiceName(short indexOfApplication,
                                              short serviceName) {
    short i;
    for (i = 0; (i < MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES) &&
                ((uniquesServiceNames[i].serviceName != serviceName) ||
                 (uniquesServiceNames[i].indexOfEntity != indexOfApplication));
         i++) {
    }
    if (i == MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES)
    {
      return false;
    }

    uniquesServiceNames[i].indexOfEntity = -1;
    uniquesServiceNames[i].serviceName = (short)0xFFFF;
    return true;
  }

  short isRegisteredUniquely(short serviceName) {
    for (short i = 0; i < MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES;
         i++)
    {
      if (uniquesServiceNames[i].serviceName == serviceName) {
        return uniquesServiceNames[i].indexOfEntity;
      }
    }
    return (short)-1;
  }

  short find_uniquely_registered_family_member(byte familyName) {
    for (short i = 0; i < MAX_UNIQUELY_REGISTERED_GLOBAL_SERVICES;
         i++)
    {
      if ((byte)(uniquesServiceNames[i].serviceName >> 8) == familyName) {
        return uniquesServiceNames[i].serviceName;
      }
    }
    return (short)0xFFFF;
  }

  byte[] process_command_APDU(byte[] command_APDU) {
    if (command_APDU == null) {
      return null;
    }
    if (command_APDU.length < 4) {
      return null;
    }
    if (command_APDU.length > 65544) {
      return null;
    }

    command_APDU received_APDU = new command_APDU();
    received_APDU.CLA = command_APDU[0];
    received_APDU.INS = command_APDU[1];
    received_APDU.P1 = command_APDU[2];
    received_APDU.P2 = command_APDU[3];

    if (command_APDU.length > 4)
    {
      if (command_APDU[4] != (byte)0x00)
      {
        if (command_APDU.length > 5)
        {
          received_APDU.Lc = read_APDU_byte_field(command_APDU[4]);
          received_APDU.Lc_presence = true;
          if (command_APDU.length ==
              (received_APDU.Lc + 5))
          {
            Util.arrayCopy(command_APDU, (short)5, received_APDU.data, (short)0,
                           (short)received_APDU.Lc);
          } else if (command_APDU.length ==
                     (received_APDU.Lc +
                      6))
          {
            Util.arrayCopy(command_APDU, (short)5, received_APDU.data, (short)0,
                           (short)received_APDU.Lc);
            received_APDU.Le = read_APDU_byte_field(
                command_APDU[(short)(command_APDU.length - 1)]);
            received_APDU.Le_presence = true;
          }
        } else
        {
          received_APDU.Le = read_APDU_byte_field(command_APDU[4]);
          received_APDU.Le_presence = true;
        }
      } else
      {
        if (command_APDU.length > 7)
        {
          received_APDU.Lc =
              read_APDU_short_field(command_APDU[5], command_APDU[6]);
          received_APDU.Lc_presence = true;
          if (command_APDU.length ==
              (received_APDU.Lc + 7))
          {
            Util.arrayCopy(command_APDU, (short)7, received_APDU.data, (short)0,
                           (short)received_APDU.Lc);
          } else if (command_APDU.length ==
                     (received_APDU.Lc +
                      9))
          {
            Util.arrayCopy(command_APDU, (short)7, received_APDU.data, (short)0,
                           (short)received_APDU.Lc);
            received_APDU.Le = read_APDU_short_field(
                command_APDU[(short)(command_APDU.length - 2)],
                command_APDU[(short)(command_APDU.length - 1)]);
            received_APDU.Le_presence = true;
          }
        } else
        {
          received_APDU.Le =
              read_APDU_short_field(command_APDU[5], command_APDU[6]);
          received_APDU.Le_presence = true;
        }
      }
    }

    /*
      switch(received_APDU.CLA)
      {
        case ...
      }
    */

    return null;
  }

  int read_APDU_byte_field(byte byteField) {
    if ((byteField + 128) == 0) {
      return (int)256;
    } else {
      return (int)byteField + 128;
    }
  }

  int read_APDU_short_field(byte MostSignificantByte,
                            byte LeastSignificantByte) {
    return 0x8000 | (MostSignificantByte << 8) | LeastSignificantByte;
  }
}
