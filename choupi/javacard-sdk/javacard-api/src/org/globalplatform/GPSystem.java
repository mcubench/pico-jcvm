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

public class GPSystem
{
	public static final byte APPLICATION_INSTALLED = (byte) 0x03;

	public static final byte APPLICATION_SELECTABLE = (byte) 0x07;

	public static final byte APPLICATION_LOCKED = (byte) 0x80;

	public static final byte SECURITY_DOMAIN_PERSONALIZED = (byte) 0x0F;

	public static final byte CARD_OP_READY = (byte) 0x01;

	public static final byte CARD_INITIALIZED = (byte) 0x07;

	public static final byte CARD_SECURED = (byte) 0x0F;

	public static final byte CARD_LOCKED = (byte) 0x7F;

	public static final byte CARD_TERMINATED = (byte) 0xFF;

	public static final byte CVM_GLOBAL_PIN = (byte) 0x11;

	public static final byte CVM_ETSI_PIN_APP_1 = (byte) 0x01;

	public static final byte CVM_ETSI_PIN_APP_2 = (byte) 0x02;

	public static final byte CVM_ETSI_PIN_APP_3 = (byte) 0x03;

	public static final byte CVM_ETSI_PIN_APP_4 = (byte) 0x04;

	public static final byte CVM_ETSI_PIN_APP_5 = (byte) 0x05;

	public static final byte CVM_ETSI_PIN_APP_6 = (byte) 0x06;

	public static final byte CVM_ETSI_PIN_APP_7 = (byte) 0x07;

	public static final byte CVM_ETSI_PIN_APP_8 = (byte) 0x08;

	public static final byte FAMILY_SECURE_CHANNEL = (byte) 0x81;

	public static final byte FAMILY_CVM = (byte) 0x82;

	public static final byte FAMILY_AUHTORITY= (byte)0x83;

	public static final byte FAMILY_AUTHORITY= (byte)0x83;

	public static final byte FAMILY_HTTP_ADMINISTRATION= (byte)0x84;

	public static final byte FAMILY_HTTP_REPORT= (byte)0x85;

	public static final byte FAMILY_USSM = (byte) 0xA0;

	public static final byte GLOBAL_SERVICE_IDENTIFIER = (byte) 0x80;

	private static final byte[] bGP_AID = {(byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0xA5, (byte) 0x51, (byte) 0x01};

	public static byte getCardContentState()
	{
		GPRegistryEntry access_point;
		AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
		access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
		return access_point.getState();
	}

	public static byte getCardState()
	{
		GPRegistryEntry access_point;
		AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
		access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
		return access_point.getCardState();
	}

	public static CVM getCVM(byte bCVMIdentifier)
	{
	  return (null);
	}

	public static SecureChannel getSecureChannel()
	{
	  return (null);
	}

	public static boolean lockCard()
	{
	    GPRegistryEntry access_point;
	    AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
	    access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
	    return access_point.setCardLifeCycleState(CARD_LOCKED);
	}

	public static boolean terminateCard()
	{
	    GPRegistryEntry access_point;
	    AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
	    access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
	    return access_point.setCardLifeCycleState(CARD_TERMINATED);
	}

	public static boolean setATRHistBytes (byte[] baBuffer, short sOffset, byte bLength)
	{
	  return (false);
	}

	public static boolean setCardContentState(byte bState)
	{
	    GPRegistryEntry access_point;
	    AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
	    access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
	    return access_point.setState(bState);
	}

	public static GPRegistryEntry getRegistryEntry(AID aid)
	{
		GPRegistryEntry access_point;
		AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
		access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
		return access_point.getRegistryEntry(aid);
	}

	public static GlobalService getService(AID serverAID, short sServiceName)
	{
	    GPRegistryEntry access_point;
	    AID GP_AID = new AID(bGP_AID, (short) 0, (byte) bGP_AID.length);
	    access_point = (GPRegistryEntry) JCSystem.getAppletShareableInterfaceObject(GP_AID, (byte) -1);
	    return access_point.getService(serverAID, sServiceName);
	}
}
