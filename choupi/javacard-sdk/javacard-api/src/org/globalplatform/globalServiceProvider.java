/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

import javacard.framework.*;

public class globalServiceProvider implements GlobalService
{
    private services[] registered_services;

    private class services
	{
	    Shareable shareable_of_service;
	    short service_name = (short) 0xFFFF;
	}

    public globalServiceProvider()
	{
	    registered_services = new services[PlateformeGlobale.MAX_GLOBAL_SERVICES_PER_INSTANCE];
	}

    public Shareable getServiceInterface(GPRegistryEntry clientRegistryEntry,
                                                 short sServiceName,
                                                 byte[] baBuffer,
                                                 short sOffset,
                                                 short sLength)
                                                 throws javacard.framework.ISOException
	{
	    short indexOfRequestedService = -1;
	    for(short i = 0; i < PlateformeGlobale.MAX_GLOBAL_SERVICES_PER_INSTANCE && (registered_services[i].service_name != (short) 0xFFFF); i++)
	    {
		if(sServiceName == registered_services[i].service_name)
		{
		    indexOfRequestedService = i;
		    i = PlateformeGlobale.MAX_GLOBAL_SERVICES_PER_INSTANCE;
		}
	    }
	    if(indexOfRequestedService == (short) -1){ISOException.throwIt((short) 0x6A88);}
	    return registered_services[indexOfRequestedService].shareable_of_service;
	}
}
