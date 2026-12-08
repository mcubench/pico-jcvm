import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;

/** Generated, read-only-on-disk APDU sender for the EE11 RTK-01 physical run. */
public final class Rtk01PhysicalSender {
  private static final String READER =
      "Pico 2 CHOUPI CCID [JCVM CCID] (EE116F37C7E4A04E) 00 00";
  private static final String CLIENT_SELECT = "00A4040009A0000001510000040100";
  private static final String NEXT_VALID = "8010000000";
  private static CardTerminal terminal;
  private static Card card;
  private static CardChannel channel;
  private static int transportFailures;

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    }
    return result;
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder();
    for (byte b : value) result.append(String.format("%02X", b & 0xff));
    return result.toString();
  }

  private static void reconnect(String reason) throws CardException {
    if (card != null) {
      try { card.disconnect(true); } catch (CardException ignored) { }
    }
    card = terminal.connect("*");
    channel = card.getBasicChannel();
    System.out.println("TRANSPORT:RECONNECTED reason=" + reason +
        " reader=" + terminal.getName() + " atr=" + hex(card.getATR().getBytes()));
  }

  private static void transmitOnce(String label, String category, String command)
      throws CardException {
    System.out.println("APDU:TX label=" + label + " category=" + category +
        " command=" + command);
    ResponseAPDU response = channel.transmit(new CommandAPDU(hex(command)));
    System.out.println("APDU:RX label=" + label + " category=" + category +
        " command=" + command + " response=" + hex(response.getBytes()));
  }

  private static void transmit(String label, String category, String command)
      throws CardException {
    try {
      transmitOnce(label, category, command);
    } catch (CardException | RuntimeException failure) {
      transportFailures++;
      System.out.println("TRANSPORT:FAIL label=" + label + " command=" + command +
          " exception=" + failure.getClass().getName() + ": " + failure.getMessage());
      reconnect("after_" + label);
      transmitOnce("NEXT_VALID_AFTER_TRANSPORT_FAILURE", "TRANSPORT_CONTROL", NEXT_VALID);
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 0) throw new IllegalArgumentException("no arguments accepted");
    List<CardTerminal> terminals = TerminalFactory.getDefault().terminals().list();
    terminal = terminals.stream().filter(t -> READER.equals(t.getName())).findFirst()
        .orElseThrow(() -> new IllegalStateException("exact EE11 reader not found"));
    System.out.println("SENDER:READER " + terminal.getName());
    reconnect("reset_after_gp_session");
    transmit("SELECT_CLIENT", "SETUP", CLIENT_SELECT);

    transmit("RTK01_LIBRARY_STATIC_READ", "RTK01_DIRECT", "8070000000");
    transmit("RTK01_HANDLE_COLLISION_GUARD", "RTK01_DIRECT_NO_COLLISION_CLAIM", "8075000000");
    transmit("RTK01_WRITE_DIRECTION", "RTK01_DIRECT", "8076000000");
    transmit("RTK01_STATIC_COHERENCE", "RTK01_DIRECT", "8071000000");
    transmit("RTK01_NEXT_VALID_CONTROL", "RTK01_CONTROL", NEXT_VALID);

    transmit("RTK02_LOCAL_ABORT_NEIGHBOR", "NEIGHBOR_NON_DECISIVE_RTK02", "804D000000");
    transmit("RTK02_SERVER_CREATED_ABORT_NEIGHBOR", "NEIGHBOR_NON_DECISIVE_RTK02", "804E000000");
    transmit("RTK05_EXCEPTION_COPY_NEIGHBOR", "NEIGHBOR_NON_DECISIVE_RTK05", "802B000000");
    transmit("NEIGHBOR_NEXT_VALID_CONTROL", "NEIGHBOR_CONTROL", NEXT_VALID);

    card.disconnect(true);
    System.out.println("SENDER:COMPLETE transport_failures=" + transportFailures +
        " note=responses_are_observations_not_secure_oracles");
  }
}
