/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package org.globalplatform;

import javacard.framework.Shareable;

public interface HTTPReportListener extends Shareable
{
	public final static short HTTP_SESSION_NO_ERROR=0x0001;

	public final static short HTTP_SESSION_ERROR=(short) 0x8001;

	public void httpAdministationSessionReport(short status);
}
