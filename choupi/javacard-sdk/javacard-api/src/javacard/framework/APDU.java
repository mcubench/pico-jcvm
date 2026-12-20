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
import javacardx.apdu.util.APDUUtil;

public final class APDU {
  private byte[] buffer;

  public static final byte STATE_INITIAL = 0;

  public static final byte STATE_PARTIAL_INCOMING = 1;

  public static final byte STATE_FULL_INCOMING = 2;

  public static final byte STATE_OUTGOING = 3;

  public static final byte STATE_OUTGOING_LENGTH_KNOWN = 4;

  public static final byte STATE_PARTIAL_OUTGOING = 5;

  public static final byte STATE_FULL_OUTGOING = 6;

  public static final byte STATE_ERROR_NO_T0_GETRESPONSE = (byte)-1;

  public static final byte STATE_ERROR_T1_IFD_ABORT = (byte)-2;

  public static final byte STATE_ERROR_IO = (byte)-3;

  public static final byte STATE_ERROR_NO_T0_REISSUE = (byte)-4;

  public static final byte PROTOCOL_MEDIA_MASK = (byte)0xF0;

  public static final byte PROTOCOL_TYPE_MASK = (byte)0x0F;

  public static final byte PROTOCOL_T0 = 0;

  public static final byte PROTOCOL_T1 = 1;

  public static final byte PROTOCOL_MEDIA_DEFAULT = (byte)0x00;

  public static final byte PROTOCOL_MEDIA_CONTACTLESS_TYPE_A = (byte)0x80;

  public static final byte PROTOCOL_MEDIA_CONTACTLESS_TYPE_B = (byte)0x90;

  public static final byte PROTOCOL_MEDIA_USB = (byte)0xA0;

  public static final byte PROTOCOL_MEDIA_HCI_APDU_GATE = (byte)0xB0;

  public static final byte PROTOCOL_MEDIA_CONTACTLESS_TYPE_F = (byte)0xB0;

  public byte[] getBuffer() {
    if (buffer == null) {
      buffer = RuntimeBridge.getAPDUBuffer();
      RuntimeBridge.setAPDUBuffer(buffer);
    }
    return buffer;
  }

  public static short getInBlockSize() {
    // The advertised T=1 ATR omits TA3, so ISO 7816-3's default IFSC applies.
    return 32;
  }

  public static short getOutBlockSize() {
    // The CCID descriptor advertises dwMaxIFSD = 0xFE.
    return (short)0x00FE;
  }

  public static byte getProtocol() {
    return PROTOCOL_T1;
  }

  public byte getNAD() {
    // NAD is unused for this single-slot, single-context CCID card.
    return 0;
  }

  public short setOutgoing() throws APDUException, ISOException {
    final short expectedLength =
        RuntimeBridge.getAPDUExpectedResponseLength();
    if (expectedLength == 0) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    return RuntimeBridge.beginAPDUOutgoing(false);
  }

  public short setOutgoingNoChaining() throws APDUException, ISOException {
    final short expectedLength =
        RuntimeBridge.getAPDUExpectedResponseLength();
    if (expectedLength == 0) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    return RuntimeBridge.beginAPDUOutgoing(true);
  }

  public void setOutgoingLength(short len) throws APDUException {
    if (RuntimeBridge.getAPDUState() != STATE_OUTGOING) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    if (len < 0) {
      APDUException.throwIt(APDUException.BAD_LENGTH);
    }
    RuntimeBridge.setAPDUOutgoingLength(len);
  }

  public short receiveBytes(short bOff) throws APDUException {
    final byte state = RuntimeBridge.getAPDUState();
    if (state != STATE_PARTIAL_INCOMING && state != STATE_FULL_INCOMING) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    if (bOff < 0) {
      APDUException.throwIt(APDUException.BUFFER_BOUNDS);
    }
    // The Pico CCID path buffers the complete short APDU before dispatch.
    // There are no additional input blocks to fetch after
    // setIncomingAndReceive() returns the command's Lc bytes.
    return 0;
  }

  public short setIncomingAndReceive() throws APDUException {
    return RuntimeBridge.receiveAPDUIncoming();
  }

  public void sendBytes(short bOff, short len) throws APDUException {
    final byte state = RuntimeBridge.getAPDUState();
    if (state != STATE_OUTGOING_LENGTH_KNOWN &&
        state != STATE_PARTIAL_OUTGOING) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    if (bOff < 0 || len < 0) {
      APDUException.throwIt(APDUException.BUFFER_BOUNDS);
    }
    final byte[] apduBuffer = getBuffer();
    if ((short)(bOff + len) > apduBuffer.length) {
      APDUException.throwIt(APDUException.BUFFER_BOUNDS);
    }
    RuntimeBridge.setAPDUOutgoing(apduBuffer, bOff, len);
  }

  public void sendBytesLong(byte[] outData, short bOff, short len)
      throws APDUException, SecurityException {
    if (outData == null) {
      throw new NullPointerException();
    }
    final byte state = RuntimeBridge.getAPDUState();
    if (state != STATE_OUTGOING_LENGTH_KNOWN &&
        state != STATE_PARTIAL_OUTGOING) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    if (bOff < 0 || len < 0) {
      APDUException.throwIt(APDUException.BUFFER_BOUNDS);
    }
    if ((short)(bOff + len) > outData.length) {
      APDUException.throwIt(APDUException.BUFFER_BOUNDS);
    }
    RuntimeBridge.setAPDUOutgoing(outData, bOff, len);
  }

  public void setOutgoingAndSend(short bOff, short len) throws APDUException {
    if (RuntimeBridge.getAPDUState() >= STATE_OUTGOING) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    setOutgoing();
    setOutgoingLength(len);
    sendBytes(bOff, len);
  }

  public byte getCurrentState() {
    return RuntimeBridge.getAPDUState();
  }

  public static APDU getCurrentAPDU() throws SecurityException {
    return RuntimeBridge.getCurrentAPDU();
  }

  public static byte[] getCurrentAPDUBuffer() throws SecurityException {
    return getCurrentAPDU().getBuffer();
  }

  public static byte getCLAChannel() {
    byte[] buffer = getCurrentAPDUBuffer();
    return buffer == null || buffer.length == 0
        ? 0
        : APDUUtil.getCLAChannel(buffer[0]);
  }

  public static void waitExtension() throws APDUException {
    if (RuntimeBridge.getAPDUState() < STATE_INITIAL) {
      APDUException.throwIt(APDUException.IO_ERROR);
    }
    if (RuntimeBridge.isAPDUOutgoingNoChaining()) {
      APDUException.throwIt(APDUException.ILLEGAL_USE);
    }
    // The CCID transport owns command timeouts and cannot yield a T=1 WTX
    // request while the VM is synchronously processing this APDU.
  }

  public boolean isCommandChainingCLA() {
    return APDUUtil.isCommandChainingCLA(getBuffer()[0]);
  }

  public boolean isSecureMessagingCLA() {
    return APDUUtil.isSecureMessagingCLA(getBuffer()[0]);
  }

  public boolean isISOInterindustryCLA() {
    return APDUUtil.isISOInterindustryCLA(getBuffer()[0]);
  }

  public boolean isValidCLA() {
    return APDUUtil.isValidCLA(getBuffer()[0]);
  }

  public short getIncomingLength() {
    return RuntimeBridge.getAPDUIncomingLength();
  }

  public short getOffsetCdata() {
    return RuntimeBridge.getAPDUDataOffset();
  }
}
