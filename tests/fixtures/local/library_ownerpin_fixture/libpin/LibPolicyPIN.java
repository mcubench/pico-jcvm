package libpin;

import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;

// DR-20261222-L1 / R042-1-1: a library OwnerPIN subclass that keeps the
// validated state itself and adds a second condition (armed). Its overrides
// must win for every receiver, including an applet subclass in another
// package.
public class LibPolicyPIN extends OwnerPIN {
  private byte gets;
  private byte sets;
  private boolean mine;
  private boolean armed;
  private byte throwMode;

  public LibPolicyPIN() {
    super((byte)3, (byte)4);
  }

  protected boolean getValidatedFlag() {
    gets++;
    if (throwMode == 1) ISOException.throwIt((short)0x6A81);
    return mine && armed;
  }

  protected void setValidatedFlag(boolean value) {
    sets++;
    if (throwMode == 2) ISOException.throwIt((short)0x6A82);
    mine = value;
  }

  public void setArmed(boolean value) { armed = value; }
  public void setThrowMode(byte mode) { throwMode = mode; }
  public byte getCount() { return gets; }
  public byte setCount() { return sets; }
}
