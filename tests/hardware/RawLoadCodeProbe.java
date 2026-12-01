import apdu4j.core.BIBO;
import apdu4j.pcsc.Readers;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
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
 */
public final class RawLoadCodeProbe {
  private static byte[] hex(String value) {
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++)
      out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  private static int load(BIBO channel, byte[] packageAid, byte[] code) throws Exception {
    GPSession gp = GPSession.discover(channel);
    gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null, GPSession.defaultMode.clone());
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

  public static void main(String[] args) throws Exception {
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
          sw[0] = load(channel, packageAid, code);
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
