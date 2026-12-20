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

public class OwnerPIN implements PIN {
  private byte tryLimit;

  private byte maxPINSize;

  private byte[] pinValue;

  private byte pinSize;

  private boolean flag = false;

  private byte triesLeft;

  protected boolean getValidatedFlag() {
    // Kept in RAM by the runtime: never written to flash, outside
    // transactions, cleared on card reset.
    return RuntimeBridge.ownerPinGetValidated(this);
  }

  protected void setValidatedFlag(boolean value) {
    RuntimeBridge.ownerPinSetValidated(this, value);
  }

  public OwnerPIN(byte tryLimit, byte maxPINSize) throws PINException {
    if ((tryLimit < 1) || (maxPINSize < 1)) {
      PINException.throwIt(PINException.ILLEGAL_VALUE);
    }
    pinValue = new byte[maxPINSize];
    this.pinSize = maxPINSize;
    this.maxPINSize = maxPINSize;
    this.tryLimit = tryLimit;
    this.triesLeft = tryLimit;

    this.flag = false;
  }

  public byte getTriesRemaining() { return this.triesLeft; }

  public boolean check(byte[] pin, short offset, byte length)
      throws ArrayIndexOutOfBoundsException, NullPointerException {
    return this.checkPIN(pin, offset, length);
  }

  protected boolean checkPIN(byte[] pin, short offset, byte length)
      throws ArrayIndexOutOfBoundsException, NullPointerException {
    boolean ret = false;

    setValidatedFlag(false);

    if (this.getTriesRemaining() == 0) {
      return false;
    }
    // The runtime writes the decrement outside any transaction and makes it
    // durable before returning, so neither an abort nor a power cut after
    // the comparison can restore the counter.
    RuntimeBridge.ownerPinSetTries(this, (byte)(this.triesLeft - 1));

    if (length != this.pinSize) {
      return false;
    }

    // Constant-time comparison.
    if (RuntimeBridge.ownerPinCompare(pin, offset, pinValue, length)) {
      this.setValidatedFlag(true);
      // Do not dispatch through reset(): subclasses may override it to update
      // auxiliary state, but a successful check must remain validated.
      RuntimeBridge.ownerPinSetTries(this, this.tryLimit);
      return true;
    }

    return false;
  }

  public boolean isValidated() { return this.getValidatedFlag(); }

  public void reset() {
    if (this.isValidated()) {
      RuntimeBridge.ownerPinSetTries(this, this.tryLimit);
      this.setValidatedFlag(false);
    }
  }

  public void update(byte[] pin, short offset, byte length)
      throws PINException {
    if (length > this.maxPINSize) {
      PINException.throwIt(PINException.ILLEGAL_VALUE);
    }

    Util.arrayCopy(pin, offset, this.pinValue, (short)0, length);
    this.pinSize = length;
    this.triesLeft = this.tryLimit;
    this.setValidatedFlag(false);
  }

  public void resetAndUnblock() {
    RuntimeBridge.ownerPinSetTries(this, this.tryLimit);
    setValidatedFlag(false);
  }

  protected void setTryLimitForSubclass(byte limit) {
    this.tryLimit = limit;
    this.triesLeft = limit;
    this.setValidatedFlag(false);
  }

  protected byte getTryLimitForSubclass() {
    return this.tryLimit;
  }

  protected void setTriesRemainingForSubclass(byte remaining) {
    // Administrative update (OwnerPINx.setTriesRemaining): it participates in
    // a transaction in progress, unlike PIN presentation.
    this.triesLeft = remaining;
    this.setValidatedFlag(false);
  }
}
