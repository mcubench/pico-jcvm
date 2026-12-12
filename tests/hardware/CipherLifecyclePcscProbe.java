import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;
import java.util.List;

/** PC/SC lifecycle client for the disposable Cipher lifecycle CAP. */
public final class CipherLifecyclePcscProbe {
  private static final byte[] APPLET_AID = {
      (byte)0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x02, 0x03, 0x01
  };
  private static final byte[] CARD_MANAGER_AID = {
      (byte)0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00
  };
  private static final String ISD_FCI =
      "6F0A8408A0000001510000009000";

  private static String hex(byte[] bytes) {
    StringBuilder text = new StringBuilder(bytes.length * 2);
    for (byte value : bytes) text.append(String.format("%02X", value & 0xff));
    return text.toString();
  }

  private static ResponseAPDU transmit(CardChannel channel, String name,
                                       CommandAPDU command,
                                       String expected) throws Exception {
    ResponseAPDU response = channel.transmit(command);
    System.out.printf("APDU:%s command=%s response=%s%n", name,
        hex(command.getBytes()), hex(response.getBytes()));
    if (!hex(response.getBytes()).equals(expected)) {
      throw new IllegalStateException(name + ": expected=" + expected +
          " actual=" + hex(response.getBytes()));
    }
    System.out.println("TEST:PASS " + name);
    return response;
  }

  private static byte[] hexBytes(String hex) {
    byte[] out = new byte[hex.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }

  private static CardChannel selectApplet(CardChannel channel) throws Exception {
    transmit(channel, "applet SELECT",
        new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID, 256), "9000");
    return channel;
  }

  private static void expectCommand(CardChannel channel, int instruction,
                                    String name, String expected)
      throws Exception {
    transmit(channel, name,
        new CommandAPDU(0x80, instruction, 0, 0, 256), expected);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1) {
      throw new IllegalArgumentException(
          "usage: CipherLifecyclePcscProbe <exact reader name>");
    }
    String requestedReader = args[0];
    CardTerminal target = null;
    List<CardTerminal> terminals = TerminalFactory.getDefault().terminals().list();
    for (CardTerminal terminal : terminals) {
      System.out.println("PCSC:READER " + terminal.getName());
      if (terminal.getName().equals(requestedReader)) target = terminal;
    }
    if (target == null) throw new IllegalStateException("reader not found: " + requestedReader);

    Card card = target.connect("*");
    try {
      // GPPro --install may leave its SCP03 session active when its PC/SC
      // connection closes. Start the lifecycle probes from a card reset so
      // the first open-channel manager checks are independent of that prior
      // host session's secure-channel state.
      card.disconnect(true);
      card = target.connect("*");
      System.out.println("PCSC:RESET complete");
      CardChannel channel = selectApplet(card.getBasicChannel());
      transmit(channel, "default ISD SELECT while applet selected",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, new byte[0], 256), ISD_FCI);
      transmit(channel, "explicit ISD SELECT while applet selected",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, CARD_MANAGER_AID, 256),
          ISD_FCI);
      channel = selectApplet(channel);
      // APDU-06 (61ac81ec): with an applet selected, GP commands route to the
      // applet, which does not implement them; the card manager is not reached.
      transmit(channel, "GP GET DATA routes to the selected applet",
          new CommandAPDU(0x80, 0xCA, 0x00, 0x66, 256), "6D00");
      transmit(channel, "protected GP command routes to the selected applet",
          new CommandAPDU(0x84, 0xF2, 0x40, 0x02,
              new byte[] {0x4f, 0x00}, 256), "6D00");
      expectCommand(channel, 10, "build transient key into Key local", "019000");
      expectCommand(channel, 9, "build transient key without retaining it", "019000");
      expectCommand(channel, 1, "build transient AES key", "019000");
      expectCommand(channel, 2, "set transient AES key", "019000");
      expectCommand(channel, 3, "create AES Cipher", "019000");
      expectCommand(channel, 4, "initialize retained Cipher", "019000");
      expectCommand(channel, 5, "Cipher works before deselect", "019000");
      expectCommand(channel, 6, "build transient RSA private key", "019000");
      expectCommand(channel, 7, "initialize transient RSA private key", "019000");
      expectCommand(channel, 8, "create RSA Cipher", "019000");
      expectCommand(channel, 11, "initialize retained RSA Cipher", "019000");

      transmit(channel, "card manager SELECT",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, CARD_MANAGER_AID, 256),
          "6F0A8408A0000001510000009000");
      channel = selectApplet(channel);
      expectCommand(channel, 2, "restore AES transient key after deselect", "019000");
      expectCommand(channel, 5, "Cipher rejects key cleared on deselect", "429000");
      expectCommand(channel, 13, "restore RSA transient key after deselect", "019000");
      expectCommand(channel, 12, "RSA Cipher copy cleared on deselect", "429000");

      expectCommand(channel, 1, "rebuild transient AES key", "019000");
      expectCommand(channel, 2, "reset-test set AES key", "019000");
      expectCommand(channel, 3, "reset-test create AES Cipher", "019000");
      expectCommand(channel, 4, "reset-test initialize Cipher", "019000");
      expectCommand(channel, 6, "reset-test build transient RSA key", "019000");
      expectCommand(channel, 7, "reset-test initialize transient RSA key", "019000");
      expectCommand(channel, 8, "reset-test create RSA Cipher", "019000");
      expectCommand(channel, 11, "reset-test initialize RSA Cipher", "019000");
      card.disconnect(true);
      card = target.connect("*");
      channel = selectApplet(card.getBasicChannel());
      expectCommand(channel, 2, "restore AES transient key after reset", "019000");
      expectCommand(channel, 5, "restored Cipher init works after AES key refill", "019000");
      expectCommand(channel, 13, "restore RSA transient key after reset", "019000");
      expectCommand(channel, 12, "restored RSA Cipher init works after key refill", "019000");
      // Cipher workspace vectors of tools/test-cipher-workspace-vpcd, including
      // RV-20261106-09 (0x15, aligned updates then an empty final) and
      // RV-20261106-10 (0x16, ISO9797 method-2 marker bounds and ILLEGAL_USE).
      expectCommand(channel, 0x0E, "workspace 0x0E", "019000");
      expectCommand(channel, 0x0F, "RV-08 persistent RSA restore remains initialized", "019000");
      expectCommand(channel, 0x17, "RV-08 all-mode update abort final coherence", "019000");
      expectCommand(channel, 0x12, "workspace 0x12", "019000");
      transmit(channel, "request GC after aborted buffer growth",
          new CommandAPDU(0x80, 0x12, 1, 0, 256), "019000");
      expectCommand(channel, 0x18, "grown Cipher buffer works after GC", "019000");
      expectCommand(channel, 0x13, "workspace 0x13", "019000");
      transmit(channel, "workspace 0x14", new CommandAPDU(0x80, 0x14, 0, 0,
          hexBytes("202122232425262728292A2B2C"), 256), "019000");
      expectCommand(channel, 0x15, "RV-09 aligned update then empty final", "019000");
      expectCommand(channel, 0x16, "RV-10 ISO9797 method-2 padding bounds", "019000");
      transmit(channel, "workspace 0x11", new CommandAPDU(0x80, 0x11, 0, 0,
          hexBytes("000102030405060708090A0B0C0D0E"), 256), "019000");
      System.out.println("TEST:SUMMARY pass=47 fail=0");
    } finally {
      card.disconnect(false);
    }
  }
}
