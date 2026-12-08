package rtklib;

import javacard.framework.APDU;
import javacard.framework.Applet;

public final class LibraryApplet extends Applet {
  private LibraryApplet() {
    ArrayFactory.bootstrap();
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new LibraryApplet();
  }

  public void process(APDU apdu) {
  }
}
