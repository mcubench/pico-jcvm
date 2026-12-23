package libpin;

import javacard.framework.OwnerPIN;

// A library OwnerPIN subclass without overrides; the applet subclass
// AppOverridePIN overrides the validated-flag hooks itself.
public class LibPlainPIN extends OwnerPIN {
  public LibPlainPIN() {
    super((byte)3, (byte)4);
  }
}
