import apdu4j.CardChannelBIBO;
import apdu4j.TerminalManager;
import pro.javacard.AID;
import pro.javacard.CAPFile;
import pro.javacard.gp.GPRegistryEntry.Privilege;
import pro.javacard.gp.GPRegistryEntry.Privileges;
import pro.javacard.gp.GPSecureChannel;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.PlaintextKeys;

import javax.smartcardio.Card;
import javax.smartcardio.CardTerminal;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

/** Descriptor-preserving loader for the pinned Windows GPPro. */
public final class LoadCapWithDescriptorJava8 {
  static final class DescriptorCap extends CAPFile {
    DescriptorCap(InputStream input) throws IOException {
      super(input);
      if (getComponent("Descriptor") == null) {
        throw new IOException("CAP has no Descriptor component");
      }
    }

    @Override
    @SuppressWarnings("deprecation")
    public byte[] getCode() {
      // GPPro 20.01.23's LOAD calls the no-argument form, which omits Descriptor.
      return super.getCode(true);
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 2) {
      throw new IllegalArgumentException("usage: LoadCapWithDescriptorJava8 <exact reader name> <CAP file>");
    }
    CAPFile cap;
    try (InputStream input = Files.newInputStream(Paths.get(args[1]))) {
      cap = new DescriptorCap(input);
    }
    List<AID> applets = cap.getAppletAIDs();
    if (applets.size() != 1) {
      throw new IllegalArgumentException("expected exactly one applet, found " + applets.size());
    }
    CardTerminal terminal = TerminalManager.getTerminalFactory(null).terminals().getTerminal(args[0]);
    if (terminal == null) {
      throw new IOException("reader not found: " + args[0]);
    }
    Card card = terminal.connect("*");
    try {
      card.beginExclusive();
      try {
        GPSession gp = GPSession.discover(CardChannelBIBO.getBIBO(card.getBasicChannel()));
        gp.openSecureChannel(PlaintextKeys.defaultKey(), GPSecureChannel.SCP03, null,
            GPSession.defaultMode.clone());
        gp.loadCapFile(cap, gp.getAID());
        AID applet = applets.get(0);
        gp.installAndMakeSelectable(cap.getPackageAID(), applet, applet,
            Privileges.set(Privilege.CardReset), null);
        System.out.printf("DESCRIPTOR_LOAD:PASS package=%s applet=%s code_bytes=%d%n",
            cap.getPackageAID(), applet, cap.getCode().length);
      } finally {
        card.endExclusive();
      }
    } finally {
      card.disconnect(false);
    }
  }
}
