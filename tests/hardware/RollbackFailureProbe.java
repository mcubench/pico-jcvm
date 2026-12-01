import apdu4j.core.BIBO;
import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import apdu4j.pcsc.Readers;
import pro.javacard.gp.GPSession;
import pro.javacard.gp.keys.PlaintextKeys;

/**
 * RV-20261106-44 physical check on a CHOUPI_ENABLE_TEST_HOOKS image with the
 * JCTransactionProbe installed. Card-manager APDU 80 FD 01 NN (authenticated)
 * queues NN flash sync failures for the next non-SELECT applet APDU only. Probe cases: 5 sets value=0x11, 6 commits
 * value=0x33 in a transaction, 7 reads value.
 *
 * Modes: run (failed commit + failed rollback, 6581 while blocked, retry),
 *        prepare-cold (leave a failed rollback pending before a reboot),
 *        verify-cold (after the reboot the old value is restored).
 */
public final class RollbackFailureProbe {
  private static final byte[] APPLET = hex("A000000062030101");
  private static int failures = 0;

  private static byte[] hex(String value) {
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++)
      out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  private static ResponseAPDU send(BIBO channel, byte[] apdu) {
    return new ResponseAPDU(channel.transceive(apdu));
  }

  private static void armSyncFailures(BIBO channel, int count) throws Exception {
    armSyncFailures(channel, count, 0);
  }

  // first: failures in the next applet APDU; second: in the one after it.
  private static void armSyncFailures(BIBO channel, int first, int second) throws Exception {
    GPSession gp = GPSession.discover(channel);
    gp.openSecureChannel(PlaintextKeys.defaultKey(), null, null, GPSession.defaultMode.clone());
    check("arm " + first + " sync failures", gp.transmit(new CommandAPDU(0x80, 0xFD, 0x01, first)).getSW(), 0x9000);
    check("arm " + second + " sync failures for the following APDU",
        gp.transmit(new CommandAPDU(0x80, 0xFD, 0x02, second)).getSW(), 0x9000);
  }

  private static void selectApplet(BIBO channel) {
    byte[] select = new byte[5 + APPLET.length];
    select[1] = (byte) 0xA4;
    select[2] = 0x04;
    select[4] = (byte) APPLET.length;
    System.arraycopy(APPLET, 0, select, 5, APPLET.length);
    check("SELECT probe", send(channel, select).getSW(), 0x9000);
  }

  private static ResponseAPDU probeCase(BIBO channel, int p1) {
    return send(channel, new byte[] {(byte) 0x80, 0x00, (byte) p1, 0x00, 0x01});
  }

  private static void check(String label, int actual, int expected) {
    boolean ok = actual == expected;
    if (!ok) failures++;
    System.out.printf("ROLLBACK:%s %s actual=%04X expected=%04X%n",
        ok ? "PASS" : "FAIL", label, actual, expected);
  }

  private static void expectValue(BIBO channel, String label, int expected) {
    ResponseAPDU response = probeCase(channel, 7);
    int value = response.getSW() == 0x9000 && response.getData().length > 0
        ? response.getData()[0] & 0xff : -1;
    check(label + " sw", response.getSW(), 0x9000);
    check(label + " value", value, expected);
  }

  private static void failedCommit(BIBO channel, int armed) throws Exception {
    armSyncFailures(channel, armed);
    selectApplet(channel);
    int sw = probeCase(channel, 6).getSW();
    boolean refused = sw != 0x9000;
    if (!refused) failures++;
    System.out.printf("ROLLBACK:%s commit with failing flash is refused sw=%04X%n",
        refused ? "PASS" : "FAIL", sw);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 2) throw new IllegalArgumentException(
        "usage: RollbackFailureProbe <reader> run|prepare-cold|verify-cold");
    String mode = args[1];
    Readers.select(args[0]).transactions(true).reset(false).run((BIBO channel) -> {
      try {
        if (mode.equals("verify-cold")) {
          selectApplet(channel);
          expectValue(channel, "cold restore keeps the pre-transaction value", 0x11);
          return null;
        }
        selectApplet(channel);
        check("baseline value write", probeCase(channel, 5).getSW(), 0x9000);
        expectValue(channel, "baseline", 0x11);
        if (mode.equals("prepare-cold")) {
          // Commit and in-APDU rollbacks fail; the next APDU's retry fails
          // too (6581), proving recovery is pending when the board reboots.
          armSyncFailures(channel, 8, 1);
          selectApplet(channel);
          int sw = probeCase(channel, 6).getSW();
          check("commit with failing flash is refused (not 9000)", sw == 0x9000 ? 0 : 1, 1);
          check("recovery pending before reboot answers 6581",
              probeCase(channel, 7).getSW(), 0x6581);
          return null;
        }
        // Commit sync fails and so does the rollback sync: recovery pending.
        failedCommit(channel, 8);
        expectValue(channel, "retried rollback restores the old value", 0x11);
        // Again, but the first retry (next applet APDU) also fails: 6581.
        armSyncFailures(channel, 8, 1);
        selectApplet(channel);
        int sw = probeCase(channel, 6).getSW();
        check("commit with failing flash is refused (not 9000)", sw == 0x9000 ? 0 : 1, 1);
        check("blocked recovery answers 6581", probeCase(channel, 7).getSW(), 0x6581);
        expectValue(channel, "recovery after the blocked retry", 0x11);
        check("normal transaction afterwards", probeCase(channel, 6).getSW(), 0x9000);
        expectValue(channel, "committed value after recovery", 0x33);
        check("restore baseline", probeCase(channel, 5).getSW(), 0x9000);
      } catch (Exception e) {
        failures++;
        System.out.println("ROLLBACK:FAIL " + e);
      }
      return null;
    });
    System.out.printf("ROLLBACK:SUMMARY mode=%s fail=%d%n", mode, failures);
    if (failures != 0) System.exit(1);
  }
}
