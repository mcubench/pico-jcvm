import java.util.Arrays;
import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CardTerminals;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;

/** RV-07: time valid deep-hierarchy execution and verify manager recovery. */
public final class DeepHierarchyPhysicalProbe {
  private static int passed;
  private static int failed;

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++)
      result[i] = (byte)Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    return result;
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder();
    for (byte item : value) result.append(String.format("%02X", item));
    return result.toString();
  }

  private static long check(CardChannel channel, String label, String command,
                            String expected) throws Exception {
    long start = System.nanoTime();
    ResponseAPDU response = channel.transmit(new CommandAPDU(hex(command)));
    long elapsed = System.nanoTime() - start;
    String actual = hex(response.getBytes());
    boolean ok = actual.equals(expected);
    System.out.printf("TEST:%s %s response=%s elapsed_ms=%.3f%n",
        ok ? "PASS" : "FAIL", label, actual, elapsed / 1_000_000.0);
    if (ok) passed++; else failed++;
    return elapsed;
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 1) throw new IllegalArgumentException("exact reader required");
    CardTerminal selected = null;
    CardTerminals terminals = TerminalFactory.getDefault().terminals();
    List<CardTerminal> readers = terminals.list();
    for (CardTerminal reader : readers) {
      System.out.println("PCSC:READER " + reader.getName());
      if (reader.getName().equals(args[0])) selected = reader;
    }
    if (selected == null) throw new IllegalStateException("reader not found: " + args[0]);
    System.out.println("PHYSICAL:IDENTITY reader=" + selected.getName());
    long[] timings = new long[8];
    Card card = selected.connect("T=1");
    try {
      CardChannel channel = card.getBasicChannel();
      String applet = "00A4040009A0000001510002040100";
      check(channel, "applet SELECT", applet, "9000");
      for (int i = 0; i < timings.length; i++)
        timings[i] = check(channel, "deep sum " + (i + 1), "8001000000", "10889000");
      check(channel, "unsupported instruction", "8002000000", "6D00");
      check(channel, "deep sum after unsupported instruction", "8001000000", "10889000");
      check(channel, "ISD SELECT", "00A4040008A00000015100000000",
          "6F0A8408A0000001510000009000");
      check(channel, "applet reSELECT", applet, "9000");
      check(channel, "deep sum after recovery", "8001000000", "10889000");
    } finally {
      card.disconnect(false);
    }
    Arrays.sort(timings);
    double median = (timings[3] + timings[4]) / 2_000_000.0;
    System.out.printf("DEEP_HIERARCHY:TIMING depth=16 samples=8 min_ms=%.3f median_ms=%.3f max_ms=%.3f%n",
        timings[0] / 1_000_000.0, median, timings[7] / 1_000_000.0);
    System.out.printf("TEST:SUMMARY pass=%d fail=%d%n", passed, failed);
    if (failed != 0) System.exit(1);
  }
}
