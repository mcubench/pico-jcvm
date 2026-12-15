package foreignapplet.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import foreignapplet.lib.Registrar;

/** Its install() registers an applet defined by the imported package instead of itself. */
public final class Installer extends Applet {
  public static void install(byte[] buffer, short offset, byte length) {
    Registrar.make();
  }

  public void process(APDU apdu) {
  }
}
