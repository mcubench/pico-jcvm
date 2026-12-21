import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.TerminalFactory;

/**
 * Focused checks for the v0.4.1 features, run from the external Windows test
 * package (Java 8 source level; the ssd-dap and fndsa modes start GPPro 26.06,
 * which needs Java 17).
 *
 * ext-apdu  <reader>                         extended SCP03 commands to the card manager
 * gp        <reader> <gp26.jar> <dir> <out>  GP lifecycle matrix and SSD/DAP
 * ssd-dap   <reader> <gp26.jar> <dir> <out>  SSD creation, DAP key, signed LOAD/INSTALL
 * fndsa     <reader> <gp26.jar> <probe.cap> <vectors.tsv> <classes> <out>
 *
 * Every check prints FEATURE:PASS or FEATURE:FAIL; the exit code is 1 on any failure.
 * Use only on a freshly flashed empty card (default SCP03 key, ISD only).
 */
public final class PicoFeatureChecks {
  private static final byte[] STATIC_KEY = new byte[16];
  private static int passed;
  private static int failed;

  static {
    for (int i = 0; i < 16; i++) STATIC_KEY[i] = (byte) (0x40 + i);
  }

  public static void main(String[] args) throws Exception {
    if (args.length == 1 && args[0].equals("gp-selftest")) {
      Gp.selftest();
      return;
    }
    if (args.length < 2) usage();
    args[1] = resolveReader(args[1]);
    switch (args[0]) {
      case "ext-apdu":
        extApdu(args[1]);
        break;
      case "gp":
        if (args.length != 5) usage();
        new Gp(args[1], args[2], args[4]).suite(args[3]);
        break;
      case "ssd-dap":
        if (args.length != 5) usage();
        new Gp(args[1], args[2], args[4]).ssdDap(args[3]);
        break;
      case "fndsa":
        if (args.length != 7) usage();
        new Gp(args[1], args[2], args[6]).fndsa(args[3], args[4], args[5]);
        break;
      default:
        usage();
    }
    System.out.printf("FEATURE:SUMMARY mode=%s pass=%d fail=%d%n", args[0], passed, failed);
    System.exit(failed == 0 && passed > 0 ? 0 : 1);
  }

  /** Exact reader name, or the one reader whose name contains the text (as GPPro --reader does). */
  private static String resolveReader(String wanted) throws Exception {
    List<String> matches = new ArrayList<>();
    for (CardTerminal terminal : TerminalFactory.getDefault().terminals().list()) {
      if (terminal.getName().equals(wanted)) return wanted;
      if (terminal.getName().contains(wanted)) matches.add(terminal.getName());
    }
    if (matches.size() != 1)
      throw new IllegalStateException("reader '" + wanted + "' matches " + matches);
    return matches.get(0);
  }

  private static void usage() {
    System.err.println("usage: see the class comment");
    System.exit(2);
  }

  private static void check(String name, boolean ok, String detail) {
    if (ok) passed++; else failed++;
    System.out.printf("FEATURE:%s %s %s%n", ok ? "PASS" : "FAIL", name, detail);
  }

  // ---------------------------------------------------------------- helpers
  static String hex(byte[] bytes) {
    StringBuilder text = new StringBuilder();
    for (byte value : bytes) text.append(String.format("%02X", value));
    return text.toString();
  }

  static byte[] fromHex(String text) {
    byte[] out = new byte[text.length() / 2];
    for (int i = 0; i < out.length; i++)
      out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  static byte[] cat(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] part : parts) out.write(part, 0, part.length);
    return out.toByteArray();
  }

  // ------------------------------------------------------------ AES-CMAC
  private static byte[] aes(byte[] key, byte[] block) throws Exception {
    Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
    return cipher.doFinal(block);
  }

  private static byte[] shiftLeft(byte[] in) {
    byte[] out = new byte[16];
    for (int i = 0; i < 16; i++)
      out[i] = (byte) (((in[i] & 0xFF) << 1) | (i < 15 ? (in[i + 1] & 0xFF) >> 7 : 0));
    if ((in[0] & 0x80) != 0) out[15] ^= 0x87;
    return out;
  }

  static byte[] cmac(byte[] key, byte[] message) throws Exception {
    byte[] k1 = shiftLeft(aes(key, new byte[16]));
    byte[] k2 = shiftLeft(k1);
    int blocks = Math.max(1, (message.length + 15) / 16);
    boolean complete = message.length > 0 && message.length % 16 == 0;
    byte[] last = new byte[16];
    int offset = (blocks - 1) * 16;
    System.arraycopy(message, offset, last, 0, message.length - offset);
    if (!complete) last[message.length - offset] = (byte) 0x80;
    byte[] subkey = complete ? k1 : k2;
    for (int i = 0; i < 16; i++) last[i] ^= subkey[i];
    byte[] x = new byte[16];
    for (int b = 0; b < blocks - 1; b++) {
      for (int i = 0; i < 16; i++) x[i] ^= message[b * 16 + i];
      x = aes(key, x);
    }
    for (int i = 0; i < 16; i++) x[i] ^= last[i];
    return aes(key, x);
  }

  private static byte[] kdf(byte[] key, int constant, byte[] context, int bits)
      throws Exception {
    byte[] data = new byte[32];
    data[11] = (byte) constant;
    data[13] = (byte) (bits >> 8);
    data[14] = (byte) bits;
    data[15] = 1;
    System.arraycopy(context, 0, data, 16, 16);
    return cmac(key, data);
  }

  // ------------------------------------------------------------ ext-apdu
  private static byte[] send(CardChannel channel, byte[] command) throws Exception {
    ByteBuffer response = ByteBuffer.allocate(4096);
    int length = channel.transmit(ByteBuffer.wrap(command), response);
    return Arrays.copyOf(response.array(), length);
  }

  private static int sw(byte[] response) {
    return response.length < 2 ? -1
        : ((response[response.length - 2] & 0xFF) << 8) | (response[response.length - 1] & 0xFF);
  }

  /** Extended command with C-MAC (level 01); returns the response, or the MAC chain on success. */
  private static final class Scp {
    final CardChannel channel;
    byte[] chain = new byte[16];
    byte[] mac;

    Scp(CardChannel channel) {
      this.channel = channel;
    }

    void authenticate() throws Exception {
      byte[] host = new SecureRandom().generateSeed(8);
      byte[] init = send(channel, cat(fromHex("8050000008"), host, new byte[] {0}));
      if (sw(init) != 0x9000 || init.length != 31)
        throw new IllegalStateException("INITIALIZE UPDATE: " + hex(init));
      byte[] context = cat(host, Arrays.copyOfRange(init, 13, 21));
      mac = kdf(STATIC_KEY, 0x06, context, 128);
      byte[] cryptogram = Arrays.copyOf(kdf(mac, 0x01, context, 64), 8);
      byte[] header = fromHex("84820100");
      byte[] full = cmac(mac, cat(chain, header, new byte[] {0x10}, cryptogram));
      chain = full;
      byte[] auth = send(channel, cat(header, new byte[] {0x10}, cryptogram,
          Arrays.copyOf(full, 8), new byte[] {0}));
      if (sw(auth) != 0x9000) throw new IllegalStateException("EXTERNAL AUTHENTICATE: " + hex(auth));
    }

    /** Short command, Lc = data + 8. */
    byte[] shortCommand(int ins, int p1, int p2, byte[] data) throws Exception {
      byte[] header = {(byte) 0x84, (byte) ins, (byte) p1, (byte) p2};
      byte lc = (byte) (data.length + 8);
      byte[] full = cmac(mac, cat(chain, header, new byte[] {lc}, data));
      chain = full;
      return send(channel, cat(header, new byte[] {lc}, data, Arrays.copyOf(full, 8),
          new byte[] {0}));
    }

    /** Extended command, MAC over 00 Lc1 Lc2 (Lc = data + 8). extra corrupts only the wire Lc. */
    byte[] extendedCommand(int ins, int p1, int p2, byte[] data, int extra) throws Exception {
      return extendedCommand(ins, p1, p2, data, extra, false);
    }

    byte[] extendedCommand(int ins, int p1, int p2, byte[] data, int extra, boolean flipMac)
        throws Exception {
      int lc = data.length + 8;
      byte[] header = {(byte) 0x84, (byte) ins, (byte) p1, (byte) p2, 0, (byte) (lc >> 8),
          (byte) lc};
      byte[] full = cmac(mac, cat(chain, header, data));
      byte[] wire = header.clone();
      if (extra != 0) {
        wire[5] = (byte) ((lc + extra) >> 8);
        wire[6] = (byte) (lc + extra);
      } else {
        chain = full;
      }
      byte[] tag = Arrays.copyOf(full, 8);
      if (flipMac) tag[7] ^= 1;
      return send(channel, cat(wire, data, tag));
    }
  }

  private static void extApdu(String readerName) throws Exception {
    CardTerminal terminal = TerminalFactory.getDefault().terminals().getTerminal(readerName);
    if (terminal == null) throw new IllegalStateException("reader not found: " + readerName);
    Card card = terminal.connect("*");
    try {
      CardChannel channel = card.getBasicChannel();
      byte[] select = send(channel, fromHex("00A4040000"));
      System.out.printf("FEATURE:INFO reader=%s select_isd_sw=%04X%n", readerName, sw(select));
      Scp scp = new Scp(channel);
      scp.authenticate();
      byte[] r = scp.extendedCommand(0xF2, 0x80, 0x02, fromHex("4F00"), 0);
      check("A extended GET STATUS passes the extended C-MAC",
          sw(r) == 0x9000 || sw(r) == 0x6310, String.format("sw=%04X", sw(r)));
      byte[] big = new byte[300];
      for (int i = 0; i < 256; i++) big[i] = (byte) i;
      r = scp.extendedCommand(0xE2, 0x00, 0x00, big, 0);
      check("B 300-byte extended command passes the MAC",
          sw(r) != 0x6982 && sw(r) != 0x6700, String.format("sw=%04X", sw(r)));
      r = scp.extendedCommand(0xF2, 0x80, 0x02, fromHex("4F00"), 1);
      check("C inconsistent extended length answers 6700", sw(r) == 0x6700,
          String.format("sw=%04X", sw(r)));
      r = scp.shortCommand(0xF2, 0x80, 0x02, fromHex("4F00"));
      check("C session survives 6700", sw(r) == 0x9000 || sw(r) == 0x6310,
          String.format("sw=%04X", sw(r)));
      // Control: a flipped MAC bit must be refused, so the checks above can fail.
      r = scp.extendedCommand(0xF2, 0x80, 0x02, fromHex("4F00"), 0, true);
      check("E extended command with a bad MAC is refused", sw(r) == 0x6982,
          String.format("sw=%04X", sw(r)));
      // A fresh INITIALIZE UPDATE leaves the channel unauthenticated.
      send(channel, cat(fromHex("8050000008"), new byte[8], new byte[] {0}));
      r = send(channel, fromHex("80CA9F7F000000"));
      check("D unauthenticated extended GET DATA answers 6700", sw(r) == 0x6700,
          String.format("sw=%04X", sw(r)));
      r = send(channel, fromHex("00A40400000005A000000151"));
      check("D unauthenticated extended SELECT answers 6700", sw(r) == 0x6700,
          String.format("sw=%04X", sw(r)));
    } finally {
      card.disconnect(true);
    }
  }

  // ------------------------------------------------------------ GPPro driver
  private static final class Gp {
    final String reader;
    final String jar;
    final File out;
    int step;

    Gp(String reader, String jar, String out) {
      this.reader = reader;
      this.jar = jar;
      this.out = new File(out);
      this.out.mkdirs();
    }

    /** Runs GPPro 26 and returns {exit code as string, output}. */
    String[] run(String name, String... args) throws Exception {
      List<String> command = new ArrayList<>();
      command.add(new File(System.getProperty("java.home"), "bin/java").getPath());
      command.add("-jar");
      command.add(jar);
      command.add("-d");
      command.add("--reader");
      command.add(reader);
      command.addAll(Arrays.asList(args));
      ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
      File log = new File(out, String.format("%03d-%s.log", ++step, name));
      long start = System.nanoTime();
      Process process = builder.redirectOutput(log).start();
      try {
        await(process, 180);
      } catch (java.io.IOException timeout) {
        elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        check(name, false, "timeout");
        throw timeout;
      }
      String text = new String(Files.readAllBytes(log.toPath()), StandardCharsets.UTF_8).replace("\r", "");
      elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      return new String[] {Integer.toString(process.exitValue()), text};
    }

    long elapsed;
    java.io.PrintWriter csv;

    static void await(Process process, int seconds) throws Exception {
      try {
        if (!process.waitFor(seconds, TimeUnit.SECONDS))
          throw new java.io.IOException("child process timeout");
      } finally {
        if (process.isAlive()) process.destroyForcibly().waitFor();
      }
    }

    void check(String name, boolean pass, String detail) {
      PicoFeatureChecks.check(name, pass, detail);
      if (csv != null) {
        csv.printf("%s,%s,%d,\"%s\"%n", name, pass ? "PASS" : "FAIL", elapsed, detail.replace("\"", "\"\""));
        csv.flush();
        if (!pass) throw new IllegalStateException(name + " failed");
      }
    }

    static boolean empty(String text) {
      return text.contains("ISD: A000000151000000 (OP_READY)")
          && !Pattern.compile("(?m)^\\s*(APP|PKG|DOM|SSD):").matcher(text).find();
    }

    static boolean level(String text, String value) {
      return Pattern.compile("(?m)^A>> .*8482" + value + "00 ").matcher(text).find();
    }

    static boolean status(String text, String sw) {
      return Pattern.compile("(?m)^A<< .* " + sw + "$").matcher(text).find();
    }

    static String vectorSummary(Process process, File log, int seconds) throws Exception {
      try {
        await(process, seconds);
      } catch (java.io.IOException timeout) {
        return "timeout after " + seconds + " seconds";
      }
      String summary = "";
      for (String line : Files.readAllLines(log.toPath(), StandardCharsets.UTF_8))
        if (line.startsWith("APDU:SUMMARY")) summary = line;
      return summary;
    }

    static boolean complete(String summary, int expected) {
      return expected > 0 && summary.matches("APDU:SUMMARY pass=" + expected
          + " fail=0 total=" + expected + " ms=[0-9]+");
    }

    static void selftest() throws Exception {
      // Windows features_20261220_182259, DF7E value after reader discovery.
      String discovery = "02000000000100010000000000000000000000001D90000000300000000E0000000000006999";
      String clean = discovery.substring(0, 52) + "000000000000000000000000";
      if (!healthy(discovery, null, true) || !healthy(discovery, discovery, true)
          || !healthy(clean, null, true) || !healthy(clean, clean, false)
          || healthy(discovery, null, false) || healthy(discovery, clean, true)
          || healthy(discovery.replace("6999", "6F00"), null, true)
          || healthy(discovery.replace("0000000E", "0000000F"), discovery, true)
          || healthy(discovery.replace("020000000001", "020000000002"), discovery, true)
          || healthy("", null, true)) throw new AssertionError("DF7E health");
      String isd = "ISD: A000000151000000 (OP_READY)";
      if (!empty(isd) || empty(isd + "\nDOM: 0102") || empty("") ||
          !level("A>> (4+0010) 84820300 10", "03") || level("84820300 ", "03") ||
          status("A>> 6982", "6982") || !status("A<< (0) 6982", "6982"))
        throw new AssertionError();
      boolean rejected = true;
      for (String line : new String[] {"", "APDU:SUMMARY pass=0 fail=0 total=0 ms=0",
          "APDU:SUMMARY pass=1 fail=0 total=1 ms=1", "APDU:SUMMARY pass=1 fail=1 total=2 ms=1",
          "APDU:SUMMARY pass=2 fail=0 total=20 ms=1"}) {
        boolean accepted = complete(line, 2);
        System.out.println((accepted ? "Accepted " : "Rejected ") + "'" + line + "'");
        rejected &= !accepted;
      }
      if (!rejected || !complete("APDU:SUMMARY pass=2 fail=0 total=2 ms=123", 2))
        throw new AssertionError("FN-DSA summary");
      File log = File.createTempFile("fndsa-selftest-", ".log");
      try {
        Process child = new ProcessBuilder(new File(System.getProperty("java.home"), "bin/java").getPath(),
            "-version").redirectErrorStream(true).redirectOutput(log).start();
        String result = vectorSummary(child, log, 0);
        if (!result.startsWith("timeout") || child.isAlive() || complete(result, 2))
          throw new AssertionError("FN-DSA timeout cleanup");
      } finally {
        Files.delete(log.toPath());
      }
      System.out.println("GP parser, DF7E health, FN-DSA summaries and timeout cleanup PASS");
    }

    String initialHealth;

    static boolean healthy(String record, String initial, boolean windows) {
      if (record.length() != 76) return false;
      String boots = record.substring(4, 12);
      String errors = record.substring(52, 60);
      if (initial != null)
        return boots.equals(initial.substring(4, 12)) && errors.equals(initial.substring(52, 60))
            && record.substring(72).equals(initial.substring(72));
      if (boots.equals("00000000") || (windows && !boots.equals("00000001"))) return false;
      // Match the Windows discovery baseline in tools/check-windows-results.py.
      return errors.equals("00000000")
          || (windows && errors.equals("0000000E") && record.endsWith("6999"));
    }

    void health(String when) throws Exception {
      if (reader.startsWith("Virtual PCD ")) return;
      String[] r = run("health-" + when, "--apdu", "00A4040008A000000151000000", "--apdu", "80CADF7E00");
      java.util.regex.Matcher m = Pattern.compile("DF7E26([A-F0-9]{76}) 9000").matcher(r[1]);
      String record = r[0].equals("0") && m.find() ? m.group(1) : "";
      boolean pass = healthy(record, initialHealth, File.separatorChar == '\\');
      String detail = record.isEmpty() ? "missing DF7E response, exit=" + r[0]
          : "boot=" + Long.parseLong(record.substring(4, 12), 16)
          + " errors=" + Long.parseLong(record.substring(52, 60), 16)
          + " last-sw=" + record.substring(72);
      check("health-" + when, pass, detail);
      if (initialHealth == null) initialHealth = record;
    }

    void suite(String dir) throws Exception {
      String digest = hex(java.security.MessageDigest.getInstance("SHA-256")
          .digest(Files.readAllBytes(Paths.get(jar))));
      if (!digest.equalsIgnoreCase("38b464deabb20f48ba4fa1379354e41e913f635a537c9ea5cd2b1e919e0f908c"))
        throw new IllegalArgumentException("Expected GPPro 26.06.04");
      String cap = new File(dir, "applet.cap").getPath();
      String pkg = "4A43416C6754657374", app = pkg + "31";
      System.out.println("reader=" + reader + " java=" + System.getProperty("java.version"));
      try (java.io.PrintWriter results = new java.io.PrintWriter(new File(out, "results.csv"), "UTF-8")) {
        csv = results;
        csv.println("case,result,elapsed_ms,expectation");
        String[] info = run("info", "--info");
        String source = System.getProperty("gp.source");
        check("info", info[0].equals("0") && info[1].contains("E000 9000")
            && (source == null || info[1].contains(source.toUpperCase(java.util.Locale.ROOT) + " 9000")),
            "factory key information and CPLC source=" + source);
        String[] plain = run("plain", "--apdu", "00A4040000", "--apdu", "80CA006600");
        check("plain", plain[0].equals("0") && plain[1].contains("6618731606072A864886FC6B01640B06092A864886FC6B040360 9000"), "card recognition");
        health("before");
        String[] before = run("initial", "--list");
        check("initial", before[0].equals("0") && empty(before[1]), "ISD only");
        String[] clr = run("clr", "--mode", "clr", "--list");
        check("clr", !clr[0].equals("0") && level(clr[1], "00") && status(clr[1], "6982"), "00 refused 6982");
        for (String spec : new String[]{"01 default","01 mac","03 enc","11 rmac","13 enc rmac","33 renc"}) {
          String[] fields = spec.split(" ");
          List<String> options = new ArrayList<>();
          for (int i = 1; i < fields.length; i++)
            if (!fields[i].equals("default")) { options.add("--mode"); options.add(fields[i]); }
          boolean dirty = false;
          try {
            for (String op : new String[]{"install","list","select","uninstall","empty"}) {
              String name = spec.replace(' ', '-') + "-" + op;
              if (op.equals("select")) {
                String[] r = run(name, "--apdu", "00A404000A" + app);
                check(name, r[0].equals("0") && Pattern.compile("(?m)^A>> .*00A40400 0A " + app + "\nA<< .* 9000$").matcher(r[1]).find(), "SELECT 9000");
                continue;
              }
              List<String> args = new ArrayList<>(options);
              args.add("--" + (op.equals("empty") ? "list" : op));
              if (op.equals("install") || op.equals("uninstall")) args.add(cap);
              if (op.equals("install")) dirty = true;
              String[] r = run(name, args.toArray(new String[0]));
              boolean pass = r[0].equals("0") && level(r[1], fields[0]);
              if (op.equals("list")) pass &= r[1].contains("PKG: " + pkg + " (LOADED)")
                  && r[1].contains("APP: " + app + " (SELECTABLE)");
              if (op.equals("empty")) pass &= empty(r[1]);
              check(name, pass, "level=" + fields[0] + " exit=" + r[0]);
              if (op.equals("empty")) dirty = false;
            }
          } finally {
            if (dirty) run("cleanup-install", "--uninstall", cap);
          }
        }
        ssdDap(dir);
        String[] fin = run("final", "--list");
        check("final", fin[0].equals("0") && onlyMandatedSsd(fin[1], "050505050505"),
            "ISD and the Mandated-DAP SSD");
        health("after");
      }
    }

    boolean ok(String name, String... args) throws Exception {
      String[] result = run(name, args);
      boolean pass = result[0].equals("0");
      check(name, pass, pass ? "" : "exit=" + result[0] + " log=" + out);
      return pass;
    }

    /** The card, not GPPro, must refuse: nonzero exit and the status word in the trace. */
    void refused(String name, String sw, String... args) throws Exception {
      String[] result = run(name, args);
      boolean pass = !result[0].equals("0") && status(result[1], sw);
      check(name, pass, "expect " + sw + (pass ? "" : " exit=" + result[0] + " log=" + out));
    }

    void listed(String name, String needle, boolean present, String... args) throws Exception {
      String[] result = run(name, args);
      boolean pass = result[0].equals("0") && result[1].contains(needle) == present;
      check(name, pass, (present ? "has " : "lacks ") + needle);
    }

    void rawSw(String name, String sw, String file) throws Exception {
      List<String> args = new ArrayList<>();
      for (String line : Files.readAllLines(Paths.get(file))) {
        if (line.trim().isEmpty()) continue;
        args.add("--secure-apdu");
        args.add(line.trim());
      }
      String[] result = run(name, args.toArray(new String[0]));
      boolean pass = result[0].equals("0")
          && Pattern.compile("(?m)^A<< .*\\) " + sw + "$").matcher(result[1]).find();
      check(name, pass, "card answers " + sw);
    }

    void ssdDap(String dir) throws Exception {
      String sd = "050505050505", sd2 = "060606060606";
      String pkg = "0102030405", jpkg = "4A43416C6754657374", japp = "4A43416C675465737431";
      String cap = new File(dir, "gp-dap-unsigned.cap").getPath();
      String jcap = new File(dir, "applet.cap").getPath();
      String dapPriv = new File(dir, "dap-priv.pem").getPath();
      String dapPub = new File(dir, "dap-pub.pem").getPath();
      String otherPriv = new File(dir, "other-priv.pem").getPath();
      String[] listing = run("list-empty", "--list");
      boolean clean = listing[0].equals("0") && empty(listing[1]);
      check("list-empty", clean, "ISD only");
      if (!clean) return;
      boolean done = false;
      try {
        // 1. SSD with Mandated DAP verification.
        ok("create-ssd", "--domain", sd, "--privs", "MandatedDAPVerification");
        String[] after = run("list-ssd", "--list");
        check("list-ssd", after[1].contains(sd) && after[1].contains("MandatedDAPVerification"),
            "SSD listed with its privilege");
        // 2. Its own keys, diversified (GPPro 26 has no SCP03 "emv" template).
        if (csv != null)
          refused("ssd-mac-key-change", "6982", "--connect", sd, "--mode", "mac",
              "--key", "default", "--lock", "kdf3:default");
        ok("lock-ssd", "--connect", sd, "--mode", "enc", "--key", "default", "--lock",
            "kdf3:default");
        ok("list-via-ssd", "--connect", sd, "--key", "kdf3:default", "--list");
        String[] old = run("ssd-old-key", "--connect", sd, "--key", "default", "--list");
        check("ssd-old-key refused", !old[0].equals("0") && old[1].contains("Card cryptogram invalid"),
            "the default key no longer opens the SSD");
        // 3. DAP public key.
        // GP-02: key loading, also of the DAP key, needs C-DECRYPTION (v0.4.1 F-03).
        refused("put-dap-key-mac-only", "6982", "--connect", sd, "--key", "kdf3:default",
            "--put-key", dapPub, "--new-keyver", "0x73");
        ok("put-dap-key", "--connect", sd, "--mode", "enc", "--key", "kdf3:default", "--put-key",
            dapPub, "--new-keyver", "0x73");
        // 4. Unsigned or wrongly signed loads are refused by the card.
        refused("load-unsigned", "6982", "-f", "--install", cap);
        refused("load-unsigned-dap-domain", "6982", "-f", "--install", cap, "--dap-domain", sd);
        refused("load-wrong-key", "6982", "--install", cap, "--dap-domain", sd, "--dap-key",
            otherPriv);
        listed("list-after-refused", "PKG: " + pkg, false, "--list");
        refused("load-unsigned-jcalgtest", "6982", "-f", "--install", jcap);
        if (csv != null) listed("unsigned-absent", "PKG: " + jpkg, false, "--list");
        // 5. Correctly signed load and install.
        ok("load-signed", "--load", cap, "--dap-domain", sd, "--dap-key", dapPriv, "--sha256");
        listed("list-after-signed", "PKG: " + pkg + " (LOADED)", true, "--list");
        ok("delete-empty-pkg", "--delete", pkg);
        ok("install-signed", "--install", jcap, "--dap-domain", sd, "--dap-key", dapPriv,
            "--sha256");
        listed("list-after-install", "APP: " + japp + " (SELECTABLE)", true, "--list");
        ok("delete-applet", "--delete", japp, "--delete", jpkg);
        // 6. An SSD session may not load or delete (GP-06).
        refused("ssd-load", "6985", "--connect", sd, "--key", "kdf3:default", "-f", "--install",
            cap);
        refused("ssd-delete", "6985", "--connect", sd, "--key", "kdf3:default", "--delete", sd);
        // 7. Load-file data block hash: wrong hash 6A80, right hash reaches the DAP check.
        rawSw("raw-bad-hash", "6A80", new File(dir, "raw-bad-hash.txt").getPath());
        rawSw("raw-good-hash", "6982", new File(dir, "raw-good-hash.txt").getPath());
        listed("list-after-raw", "PKG: " + pkg, false, "--list");
        // 8. A second SD can be deleted. The Mandated-DAP SD cannot (6985,
        // user decision 2026-12-20): it stays, and so does the DAP rule.
        ok("create-ssd2", "--domain", sd2, "--privs", "DAPVerification");
        listed("list-two-ssd", sd2, true, "--list");
        ok("delete-ssd2", "--delete", sd2);
        refused("delete-ssd", "6985", "--delete", sd);
        String[] fin = run("list-final", "--list");
        check("list-final Mandated-DAP SSD only", fin[0].equals("0") && onlyMandatedSsd(fin[1], sd)
            && !fin[1].contains(sd2), "ISD and the Mandated-DAP SSD, no package");
        refused("load-unsigned-final", "6982", "-f", "--install", jcap);
        done = true;
      } finally {
        // Best-effort cleanup; the Mandated-DAP SSD stays until an empty-card reflash.
        if (!done) run("cleanup", "-f", "--delete", sd2, "--delete", japp, "--delete", jpkg,
            "--delete", pkg);
        System.out.println("NOTE: the card keeps the Mandated-DAP SSD " + sd
            + "; flash the empty-card UF2 before any other run.");
      }
    }

    // ISD plus the given SSD, nothing else (no package, applet or other SD).
    static boolean onlyMandatedSsd(String text, String sd) {
      return text.contains("ISD: A000000151000000 (OP_READY)")
          && !Pattern.compile("(?m)^\\s*(APP|PKG):").matcher(text).find()
          && Pattern.compile("(?m)^\\s*(DOM|SSD): " + sd).matcher(text).find();
    }

    void fndsa(String probeCap, String vectors, String classes) throws Exception {
      String packageAid = "A000000151000301", appletAid = "A00000015100030101";
      int expected = Integer.parseInt(new String(Files.readAllBytes(
          Paths.get(vectors).resolveSibling("fndsa-count.txt")), StandardCharsets.US_ASCII).trim());
      boolean installed = false;
      try {
        installed = ok("install-probe", "--install", probeCap);
        if (!installed) return;
        List<String> command = new ArrayList<>();
        command.add(new File(System.getProperty("java.home"), "bin/java").getPath());
        command.add("-cp");
        command.add(classes);
        command.add("ApduVectorRunner");
        command.add(reader);
        command.add(appletAid);
        command.add(vectors);
        File log = new File(out, "fndsa-vectors.log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log).start();
        String summary = vectorSummary(process, log, 600);
        check("fndsa vectors", process.exitValue() == 0 && complete(summary, expected), summary);
      } finally {
        if (installed) ok("delete-probe", "-f", "--delete", packageAid);
      }
    }
  }
}
