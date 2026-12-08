import apdu4j.core.BIBO;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import apdu4j.pcsc.Readers;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.keys.PlaintextKeys;

/** Generated review sender: issue authenticated GP DELETE with an explicit P2. */
public final class RawDeleteProbe {
  private static byte[] hex(String value) {
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++)
      out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  public static void main(String[] args) throws Exception {
    int transportFailures = 0;
    for (int i = 1; i < args.length; i++) {
      String[] parts = args[i].split(":");
      byte[] aid = hex(parts[0]);
      int p2 = Integer.parseInt(parts[1], 16);
      byte[] data = new byte[aid.length + 2];
      data[0] = 0x4F;
      data[1] = (byte) aid.length;
      System.arraycopy(aid, 0, data, 2, aid.length);
      try {
        Readers.select(args[0]).transactions(true).reset(false).run((BIBO channel) -> {
          try {
            GPSession gp = GPSession.discover(channel);
            gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null,
                GPSession.defaultMode.clone());
            ResponseAPDU response = gp.transmit(new CommandAPDU(0x80, 0xE4, 0, p2, data, 256));
            System.out.printf("RTK07:DELETE aid=%s p2=%02X sw=%04X%n",
                parts[0].toUpperCase(), p2, response.getSW());
          } catch (Exception e) {
            throw new RuntimeException(e);
          }
          return null;
        });
      } catch (Exception e) {
        transportFailures++;
        System.out.printf("RTK07:DELETE aid=%s p2=%02X transport_error=%s%n",
            parts[0].toUpperCase(), p2, e);
      }
    }
    System.out.printf("RTK07:DELETE_SUMMARY requests=%d transport_failures=%d%n",
        args.length - 1, transportFailures);
    if (transportFailures != 0) System.exit(1);
  }
}
