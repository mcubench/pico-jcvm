package foreignapplet.lib;

import javacard.framework.APDU;
import javacard.framework.Applet;

/**
 * An applet package's class that registers a new instance of itself. It is
 * loaded but never installed; the client package calls make() instead.
 */
public class Registrar extends Applet {
  protected Registrar() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new Registrar();
  }

  public static void make() {
    new Registrar();
  }

  public void process(APDU apdu) {
  }
}
