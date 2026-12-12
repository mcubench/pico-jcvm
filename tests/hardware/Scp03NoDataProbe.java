import apdu4j.core.BIBO;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import apdu4j.pcsc.Readers;
import java.util.HexFormat;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.keys.PlaintextKeys;

/**
 * RV-20261106-12: send a protected case-3 command with no data and no Le
 * (CLA 84, Lc 08, C-MAC only: 13 bytes) under a C-MAC channel whose MAC
 * GPPro computes independently of the card. Passes when the card accepts that
 * command and the next protected command in the same channel. Prints every
 * command as it goes on the wire. GPPro always appends Le; the MAC covers
 * the header and Lc but not Le, so the wire layer drops that trailing 00 from
 * the no-data command to send exactly 13 bytes.
 * Usage: java -cp <classes>:gp.jar Scp03NoDataProbe '<exact reader>' [corrupt]
 * With `corrupt`, one MAC byte of that command is flipped and the card must
 * refuse it (control: the probe can fail).
 */
public final class Scp03NoDataProbe {
  public static void main(String[] args) throws Exception {
    int[] failures = {0};
    boolean[] sentThirteen = {false};
    boolean corrupt = args.length > 1 && args[1].equals("corrupt");
    Readers.select(args[0]).transactions(true).reset(false).run((BIBO raw) -> {
      BIBO logged = command -> {
        if (command.length == 14 && (command[0] & 0xFF) == 0x84 && command[1] == (byte) 0xF2 &&
            command[4] == 0x08 && command[13] == 0x00) {
          command = java.util.Arrays.copyOf(command, 13);
          if (corrupt) command[12] ^= 1;
        }
        if (command.length == 13) sentThirteen[0] = true;
        System.out.printf("WIRE:>> len=%d %s%n", command.length, HexFormat.of().withUpperCase().formatHex(command));
        byte[] response = raw.transceive(command);
        System.out.printf("WIRE:<< %s%n", HexFormat.of().withUpperCase().formatHex(response));
        return response;
      };
      try {
        GPSession gp = GPSession.discover(logged);
        gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null, GPSession.defaultMode.clone());
        // Case 1 with no Le: wrapping adds only the 8-byte C-MAC as data.
        ResponseAPDU first = gp.transmit(new CommandAPDU(0x80, 0xF2, 0x80, 0x02));
        ResponseAPDU second = gp.transmit(new CommandAPDU(HexFormat.of().parseHex("80F28002024F0000")));
        boolean ok = sentThirteen[0] && (corrupt ? first.getSW() != 0x9000
            : first.getSW() == 0x9000 && second.getSW() == 0x9000);
        System.out.printf("SCP03_NODATA:%s first_sw=%04X second_sw=%04X%n", ok ? "PASS" : "FAIL",
            first.getSW(), second.getSW());
        if (!ok) failures[0]++;
      } catch (Exception e) {
        System.out.printf("SCP03_NODATA:FAIL %s%n", e);
        failures[0]++;
      }
      return null;
    });
    System.exit(failures[0] == 0 ? 0 : 1);
  }
}
