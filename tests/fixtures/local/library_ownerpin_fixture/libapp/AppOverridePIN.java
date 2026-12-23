package libapp;

import libpin.LibPlainPIN;

// Overrides the hooks below a library class that has none. Its policy never
// reports the PIN as validated.
class AppOverridePIN extends LibPlainPIN {
  byte gets;
  byte sets;
  boolean mine;

  AppOverridePIN() {
    super();
  }

  protected boolean getValidatedFlag() {
    gets++;
    return false;
  }

  protected void setValidatedFlag(boolean value) {
    sets++;
    mine = value;
  }
}
