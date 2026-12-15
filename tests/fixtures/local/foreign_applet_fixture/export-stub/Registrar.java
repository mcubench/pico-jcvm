package foreignapplet.lib;

import javacard.framework.APDU;
import javacard.framework.Applet;

/**
 * Export-file stub for the real Registrar in ../lib. The converter exports
 * nothing for an applet package, so the client links against this abstract
 * library variant. Keep the public members and their order identical to the
 * real class: the export tokens must match.
 */
public abstract class Registrar extends Applet {
  protected Registrar() {
  }

  public static void install(byte[] buffer, short offset, byte length) {
  }

  public static void make() {
  }

  public void process(APDU apdu) {
  }
}
