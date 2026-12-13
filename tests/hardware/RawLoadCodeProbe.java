import apdu4j.core.BIBO;
import apdu4j.pcsc.Readers;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import pro.javacard.capfile.AID;
import pro.javacard.gp.GPException;
import pro.javacard.gp.GPRegistryEntry;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.GPUtils;
import pro.javacard.gp.keys.PlaintextKeys;

/**
 * CAPIN-07 / G4 physical acceptance: LOAD exact raw load images (the bytes the
 * VPCD malformed-CAP test sends) and check each final LOAD status word.
 * Usage: RawLoadCodeProbe <reader> <package AID hex> <expected SW hex> <file>...
 * Each file gets a fresh SCP03 session. Prints RAW_LOAD:PASS/FAIL per file.
 * Install-reject mode (CAPIN-05): RawLoadCodeProbe <reader> <package AID hex>
 * install-reject <applet AID hex> <file>... (see installReject).
 * Runtime mode (RV-20261106-01): RawLoadCodeProbe <reader> <package AID hex>
 * run <applet AID hex> <file>... loads and installs each image, runs the
 * VPCD test's APDU sequence (process must fail with 6F00, then the card
 * manager and applet stay selectable) and deletes the package.
 * Receiver mode (CAPIN-05): the same with "run-receiver": the faulting code
 * runs during SELECT, so SELECT answers 6F00 and a process APDU 6999.
 */
public final class RawLoadCodeProbe {
  private static byte[] hex(String value) {
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++)
      out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  private static int load(BIBO channel, byte[] packageAid, byte[] code,
      boolean[] owned) throws Exception {
    GPSession gp = GPSession.discover(channel);
    gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null, GPSession.defaultMode.clone());
    if (owned != null) {
      if (gp.getRegistry().allPackageAIDs().contains(new AID(packageAid))) return 0x6A80;
      owned[0] = true;
    }
    byte[] domain = gp.getAID().getBytes();
    ByteArrayOutputStream params = new ByteArrayOutputStream();
    params.write(packageAid.length);
    params.writeBytes(packageAid);
    params.write(domain.length);
    params.writeBytes(domain);
    params.write(0);
    params.writeBytes(GPUtils.encodeLength(0));
    ResponseAPDU response = gp.transmit(new CommandAPDU(GPSession.CLA_GP,
        GPSession.INS_INSTALL, GPSession.P1_INSTALL_FOR_LOAD, 0, params.toByteArray(), 256));
    if (response.getSW() != 0x9000) return response.getSW();
    ByteArrayOutputStream block = new ByteArrayOutputStream();
    block.write(0xC4);
    block.writeBytes(GPUtils.encodeLength(code.length));
    block.writeBytes(code);
    List<byte[]> blocks = GPUtils.splitArray(block.toByteArray(), 220);
    for (int i = 0; i < blocks.size(); i++) {
      int p1 = i == blocks.size() - 1 ? 0x80 : 0x00;
      response = gp.transmit(new CommandAPDU(GPSession.CLA_GP, GPSession.INS_LOAD, p1,
          i & 0xff, blocks.get(i), 256));
      if (response.getSW() != 0x9000) return response.getSW();
    }
    return 0x9000;
  }

  private static boolean expect(BIBO channel, String label, String command, String expected) {
    ResponseAPDU response = new ResponseAPDU(channel.transceive(hex(command)));
    String actual = hexString(response.getBytes());
    boolean ok = actual.equalsIgnoreCase(expected);
    System.out.printf("RAW_RUN:%s %s actual=%s expected=%s%n", ok ? "PASS" : "FAIL",
        label, actual, expected);
    return ok;
  }

  private static String hexString(byte[] bytes) {
    StringBuilder out = new StringBuilder();
    for (byte b : bytes) out.append(String.format("%02X", b));
    return out.toString();
  }

  private static int run(String reader, byte[] packageAid, byte[] appletAid, Path file,
      String selectSw, String processSw) throws Exception {
    byte[] code = Files.readAllBytes(file);
    int[] failures = new int[1];
    boolean[] owned = new boolean[1];
    Readers.select(reader).transactions(true).reset(false).run((BIBO channel) -> {
      try {
        int sw = load(channel, packageAid, code, owned);
        if (sw != 0x9000) {
          System.out.printf("RAW_RUN:FAIL %s LOAD sw=%04X%n", file.getFileName(), sw);
          failures[0]++;
          return null;
        }
        GPSession gp = GPSession.discover(channel);
        gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null,
            GPSession.defaultMode.clone());
        gp.installAndMakeSelectable(new AID(packageAid), new AID(appletAid),
            new AID(appletAid), EnumSet.noneOf(GPRegistryEntry.Privilege.class), null);
        String select = String.format("00A40400%02X%s00", appletAid.length, hexString(appletAid));
        String isd = "00A4040008A00000015100000000";
        String fci = "6F0A8408A0000001510000009000";
        if (!expect(channel, "SELECT applet", select, selectSw)) failures[0]++;
        if (!expect(channel, "faulting process", "B0E1000000", processSw)) failures[0]++;
        if (!expect(channel, "SELECT ISD after fault", isd, fci)) failures[0]++;
        if (!expect(channel, "reSELECT applet", select, selectSw)) failures[0]++;
        if (!expect(channel, "SELECT ISD again", isd, fci)) failures[0]++;
        if (!expect(channel, "GP GET DATA", "80CA006600",
            "6618731606072A864886FC6B01640B06092A864886FC6B0403609000")) failures[0]++;
      } catch (Exception e) {
        System.out.printf("RAW_RUN:FAIL %s %s%n", file.getFileName(), e);
        failures[0]++;
      }
      return null;
    });
    Readers.select(reader).transactions(true).reset(false).run((BIBO channel) -> {
      try {
        GPSession gp = GPSession.discover(channel);
        gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null,
            GPSession.defaultMode.clone());
        if (owned[0]) gp.deleteAID(new AID(packageAid), true);
      } catch (Exception e) {
        System.out.printf("RAW_RUN:FAIL delete %s %s%n", file.getFileName(), e);
        failures[0]++;
      }
      return null;
    });
    System.out.printf("RAW_RUN:%s file=%s%n", failures[0] == 0 ? "PASS" : "FAIL",
        file.getFileName());
    return failures[0];
  }

  // CAPIN-05: LOAD must succeed, INSTALL must be refused, the applet must
  // not be selectable, and the loaded package must delete cleanly.
  private static int installReject(String reader, byte[] packageAid, byte[] appletAid,
                                   Path file) throws Exception {
    byte[] code = Files.readAllBytes(file);
    int[] failures = new int[1];
    boolean[] owned = new boolean[1];
    Readers.select(reader).transactions(true).reset(false).run((BIBO channel) -> {
      try {
        int sw = load(channel, packageAid, code, owned);
        if (sw != 0x9000) {
          System.out.printf("RAW_INSTALL_REJECT:FAIL %s LOAD sw=%04X%n", file.getFileName(), sw);
          failures[0]++;
          return null;
        }
        GPSession gp = GPSession.discover(channel);
        gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null,
            GPSession.defaultMode.clone());
        try {
          gp.installAndMakeSelectable(new AID(packageAid), new AID(appletAid),
              new AID(appletAid), EnumSet.noneOf(GPRegistryEntry.Privilege.class), null);
          System.out.printf("RAW_INSTALL_REJECT:FAIL %s INSTALL accepted%n", file.getFileName());
          failures[0]++;
        } catch (GPException refused) {
          // Only the ROM validation refusal counts. Another status, or a
          // host/transport error (caught below), means the parser was not
          // shown to reject this CAP (daily review 2026-12-12 #6).
          if (refused.sw == 0x6F00) {
            System.out.printf("RAW_INSTALL_REJECT:INFO %s INSTALL refused sw=6F00%n",
                file.getFileName());
          } else {
            System.out.printf("RAW_INSTALL_REJECT:FAIL %s INSTALL refused sw=%04X, expected 6F00: %s%n",
                file.getFileName(), refused.sw, refused.getMessage());
            failures[0]++;
          }
        }
        String select = String.format("00A40400%02X%s00", appletAid.length, hexString(appletAid));
        if (!expect(channel, "SELECT refused applet", select, "6A82")) failures[0]++;
      } catch (Exception e) {
        System.out.printf("RAW_INSTALL_REJECT:FAIL %s %s%n", file.getFileName(), e);
        failures[0]++;
      }
      return null;
    });
    Readers.select(reader).transactions(true).reset(false).run((BIBO channel) -> {
      try {
        GPSession gp = GPSession.discover(channel);
        gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null,
            GPSession.defaultMode.clone());
        if (owned[0]) gp.deleteAID(new AID(packageAid), true);
      } catch (Exception e) {
        System.out.printf("RAW_INSTALL_REJECT:FAIL delete %s %s%n", file.getFileName(), e);
        failures[0]++;
      }
      return null;
    });
    System.out.printf("RAW_INSTALL_REJECT:%s file=%s%n", failures[0] == 0 ? "PASS" : "FAIL",
        file.getFileName());
    return failures[0];
  }

  public static void main(String[] args) throws Exception {
    if (args.length >= 5 && args[2].equals("install-reject")) {
      int failures = 0;
      for (int index = 4; index < args.length; index++) {
        failures += installReject(args[0], hex(args[1]), hex(args[3]), Path.of(args[index]));
      }
      System.exit(failures == 0 ? 0 : 1);
    }
    if (args.length >= 5 && (args[2].equals("run") || args[2].equals("run-receiver"))) {
      boolean receiver = args[2].equals("run-receiver");
      int failures = 0;
      for (int index = 4; index < args.length; index++)
        failures += run(args[0], hex(args[1]), hex(args[3]), Path.of(args[index]),
            receiver ? "6F00" : "9000", receiver ? "6999" : "6F00") == 0 ? 0 : 1;
      System.out.printf("RAW_RUN:SUMMARY files=%d fail=%d%n", args.length - 4, failures);
      if (failures != 0) System.exit(1);
      return;
    }
    if (args.length < 4)
      throw new IllegalArgumentException(
          "usage: RawLoadCodeProbe <reader> <package AID hex> <expected SW hex> <file>...");
    byte[] packageAid = hex(args[1]);
    int expected = Integer.parseInt(args[2], 16);
    int failures = 0;
    for (int index = 3; index < args.length; index++) {
      byte[] code = Files.readAllBytes(Path.of(args[index]));
      int[] sw = new int[1];
      Readers.select(args[0]).transactions(true).reset(false).run((BIBO channel) -> {
        try {
          sw[0] = load(channel, packageAid, code, null);
        } catch (Exception e) {
          throw new RuntimeException(e);
        }
        return null;
      });
      boolean ok = sw[0] == expected;
      if (!ok) failures++;
      System.out.printf("RAW_LOAD:%s file=%s sw=%04X expected=%04X%n",
          ok ? "PASS" : "FAIL", Path.of(args[index]).getFileName(), sw[0], expected);
    }
    System.out.printf("RAW_LOAD:SUMMARY files=%d fail=%d%n", args.length - 3, failures);
    if (failures != 0) System.exit(1);
  }
}
