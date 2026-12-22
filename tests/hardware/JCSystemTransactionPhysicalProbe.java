import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;
import java.util.List;

/** Physical PC/SC probe for transaction rollback and commit-capacity usage. */
public final class JCSystemTransactionPhysicalProbe {
  private static final byte[] APPLET_AID = {
      (byte)0xA0, 0x00, 0x00, 0x00, 0x62, 0x03, 0x01, 0x01
  };

  private static String hex(byte[] bytes) {
    StringBuilder text = new StringBuilder(bytes.length * 2);
    for (byte value : bytes) {
      text.append(String.format("%02X", value & 0xff));
    }
    return text.toString();
  }

  private static long u16(byte[] bytes, int offset) {
    return ((long)(bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xffL);
  }

  private static byte[] exchange(CardChannel channel, String name,
                                 CommandAPDU command) throws Exception {
    ResponseAPDU response = channel.transmit(command);
    System.out.printf("APDU:%s command=%s response=%s sw=%04X%n", name,
        hex(command.getBytes()), hex(response.getBytes()), response.getSW());
    if (response.getSW() != 0x9000) {
      throw new IllegalStateException(name + " returned SW=" +
          String.format("%04X", response.getSW()));
    }
    return response.getData();
  }

  private static byte[] probe(CardChannel channel, int p1) throws Exception {
    return exchange(channel, "JCTransactionProbe_" + p1,
        new CommandAPDU(0x80, 0x00, p1, 0x00, new byte[0], 256));
  }

  private static void benchmarkPersistentArray(CardChannel channel)
      throws Exception {
    int[] expected = {64, 128, 192};
    for (int round = 0; round < expected.length; round++) {
      long started = System.nanoTime();
      byte[] result = probe(channel, 99);
      long elapsedNanos = System.nanoTime() - started;
      if (result.length != 2 || result[0] != 0 ||
          (result[1] & 0xff) != expected[round]) {
        throw new IllegalStateException("persistent array benchmark result=" +
            hex(result) + " round=" + round);
      }
      System.out.printf("BENCHMARK:PERSISTENT_ARRAY_ACCESS round=%d " +
          "iterations=192 elapsed_us=%d%n", round + 1,
          elapsedNanos / 1000);
    }
    System.out.println("TEST:PASS persistent_array_access_benchmark");
  }

  // RV-20261106-43: interpreted call/return cost (one frame-list node per
  // call). Case 125 recurses P2 extra frames; compare depth 62 with depth 0.
  private static void benchmarkMethodCalls(CardChannel channel)
      throws Exception {
    for (int round = 0; round < 3; round++) {
      long[] elapsed = new long[2];
      int[] depths = {0, 62};
      for (int i = 0; i < 2; i++) {
        long started = System.nanoTime();
        exchange(channel, "JCTransactionProbe_125_depth" + depths[i],
            new CommandAPDU(0x80, 0x00, 125, depths[i], new byte[0], 256));
        elapsed[i] = System.nanoTime() - started;
      }
      System.out.printf("BENCHMARK:METHOD_CALLS round=%d depth0_us=%d " +
          "depth62_us=%d per_call_us=%d%n", round + 1, elapsed[0] / 1000,
          elapsed[1] / 1000, (elapsed[1] - elapsed[0]) / 62 / 1000);
    }
    System.out.println("TEST:PASS method_call_benchmark");
  }

  private static void benchmarkPersistentArrayLength(CardChannel channel)
      throws Exception {
    for (int round = 0; round < 3; round++) {
      long started = System.nanoTime();
      byte[] result = probe(channel, 101);
      long elapsedNanos = System.nanoTime() - started;
      if (result.length != 2 || result[0] != 0 || result[1] != 0) {
        throw new IllegalStateException("persistent array length benchmark=" +
            hex(result));
      }
      System.out.printf("BENCHMARK:PERSISTENT_ARRAY_LENGTH round=%d " +
          "iterations=1024 elapsed_us=%d%n", round + 1,
          elapsedNanos / 1000);
    }
    System.out.println("TEST:PASS persistent_array_length_benchmark");
  }

  private static void expectByte(CardChannel channel, int p1, int expected,
                                 String description) throws Exception {
    byte[] data = probe(channel, p1);
    if (data.length != 1 || (data[0] & 0xff) != expected) {
      throw new IllegalStateException(description + ": expected=" +
          String.format("%02X", expected) + " got=" + hex(data));
    }
    System.out.println("TEST:PASS " + description);
  }

  /**
   * Single-APDU JCSystem, AID, APDU and Applet.register API cases that the
   * VPCD suite runs without special handling (tests/integration/
   * jcsystem_transaction_applet_test.py): P1, expected data, label.
   */
  private static final Object[][] API_CASES = {
    {24, "01", "JCSystem invalid memory type throws SystemException with reason"},
    {28, "01", "transient byte/object arrays preserve clear events and values"},
    // RV-20261106-52: the probe's select() callback allocated a CLEAR_ON_DESELECT
    // array when the session's SELECT ran; case 94 reports that result.
    {94, "01", "CLEAR_ON_DESELECT byte-array allocation is allowed during the select callback"},
    {29, "01", "invalid transient array event throws SystemException.ILLEGAL_VALUE"},
    {34, "00", "requestObjectDeletion is accepted (ARM builds enable object deletion)"},
    {35, "01", "isAppletActive recognizes the current applet and rejects an unknown AID"},
    {36, "01", "global byte array access and CLEAR_ON_RESET classification"},
    {37, "03", "global array invalid type and negative size exceptions"},
    {38, "01", "global array references cannot be stored in instance fields"},
    {39, "01", "global array references cannot be stored in static fields"},
    {40, "01", "global array references cannot be stored in array components"},
    {42, "01", "ordinary byte arrays are not integrity-sensitive"},
    {43, "03", "assertIntegrity rejects unsupported arrays and null"},
    {44, "0F", "integrity-sensitive array creation validation and unsupported reason"},
    {45, "03", "clearArray rejects non-sensitive arrays and null"},
    {46, "01", "integrity-sensitive array support is reported as false"},
    {47, "03", "integrity-sensitive query handles instances and null"},
    {48, "03", "shareable lookup returns null for absent servers and the default applet method"},
    {59, "01", "APDU.getCurrentAPDU returns the active process APDU object"},
    {61, "01", "APDU.getCurrentAPDUBuffer returns the active process buffer"},
    {63, "01", "APDU.waitExtension rejects no-chaining mode"},
    {64, "01", "APDU.waitExtension is accepted for normal outgoing mode"},
    {65, "01", "JCSystem.lookupAID returns only a matching installed AID"},
    {66, "0F", "JCSystem.lookupAID validates null and byte-array bounds"},
    {67, "04", "Applet.register() is rejected outside installation"},
    {68, "04", "Applet.register(AID) is rejected outside installation"},
    {69, "01", "Applet.register(AID) rejects an invalid AID length"},
    {75, "01", "AID byte-array equality returns false for null and compares valid full and partial AIDs"},
    {135, "03", "Util.arrayCompare rejects null and negative length"},
    {136, "01", "JCSystem.isTransient(null) returns NOT_A_TRANSIENT_OBJECT"},
    {137, "01", "APDU.receiveBytes before incoming state reports ILLEGAL_USE"},
  };

  private static void apiCases(CardChannel channel) throws Exception {
    for (Object[] c : API_CASES) {
      int p1 = (Integer) c[0];
      expectRaw(channel, String.format("8000%02X0000", p1), c[1] + "9000",
          "api_" + p1 + " " + c[2]);
    }
  }

  /** Send a raw APDU and require the exact response data and status word. */
  private static void expectRaw(CardChannel channel, String command,
                                String expected, String description)
      throws Exception {
    ResponseAPDU response = channel.transmit(new CommandAPDU(unhex(command)));
    String actual = hex(response.getBytes());
    System.out.printf("APDU:%s command=%s response=%s%n", description, command,
        actual);
    if (!actual.equals(expected)) {
      throw new IllegalStateException(description + ": expected=" + expected +
          " got=" + actual);
    }
    System.out.println("TEST:PASS " + description);
  }

  private static byte[] unhex(String text) {
    byte[] bytes = new byte[text.length() / 2];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte)Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
    }
    return bytes;
  }

  /** Cases for docs/review_claude_20261127.md findings. */
  private static void reviewFindingCases(CardChannel channel) throws Exception {
    String counts = hex(probe(channel, 55));
    expectRaw(channel, "00A4040007F000000001234500", "6A82",
        "unknown AID SELECT returns 6A82");
    if (!hex(probe(channel, 55)).equals(counts)) {
      throw new IllegalStateException("unknown AID SELECT changed the selection");
    }
    System.out.println("TEST:PASS unknown AID SELECT preserves the current applet");
    String[][] cases = {
        {"8000850000", "119000", "abort restores an ordinary local array"},
        {"8000860000", "019000", "abort clears a reference allocated in the transaction"},
        {"8000870000", "039000", "Util.arrayCompare rejects null and negative length"},
        {"8000880000", "019000", "JCSystem.isTransient(null) is NOT_A_TRANSIENT_OBJECT"},
        {"8000890000", "019000", "receiveBytes before incoming state is ILLEGAL_USE"},
        {"80008A0000", "6281", "short outgoing length above 256 is BAD_LENGTH"},
        {"80008B0000", "6281", "no-chaining outgoing length above 252 is BAD_LENGTH"},
        {"80008C0000", "426283", "completed output survives a warning status"},
        {"80008D0000", "010203049000", "dense int switch uses 32-bit bounds"},
        {"00C0000001", "429000", "GET RESPONSE without pending data reaches the applet"},
        {"00CB3FFF00", "439000", "ISO GET DATA reaches the selected applet (APDU-06)"},
        {"00CB3FFF0100", "439000", "case-3 command without Le returns response data"},
        {"8000A00000", "019000", "Cipher doFinal after clearKey throws UNINITIALIZED_KEY"},
        {"8000A10000", "019000", "Cipher is unusable after a failed re-init"},
        {"8000A20000", "019000", "Cipher refuses to run after an aborted re-init with a cleared key"},
        {"8000A30000", "019000", "clearKey then setKey does not revive the init key bytes"},
        {"8000A70000", "009000", "Cipher refuses after clearKey or setKey for DES, transient AES update, GCM, RSA-CRT"},
        {"8000A80000", "019000", "Cipher refuses a key created in an aborted transaction"},
        {"8000A90000", "009000", "Signature and KeyAgreement refuse a cleared key with UNINITIALIZED_KEY"},
        {"8000AA0000", "019000", "transient DES, HMAC and EC deselect keys set up"},
        {"00A4040008A000000062030101", "9000", "reselect clears CLEAR_ON_DESELECT keys"},
        {"8000AB0000", "009000", "transient DES, HMAC and EC deselect keys and their engines are cleared after deselect"},
        {"8000AC0000", "009000", "DES-CBC, AES-CTR, AES-GCM and OneShot refuse after clearKey with a positive run first"},
        {"8000AD0000", "009000", "init with a built but unset key throws UNINITIALIZED_KEY for Cipher, Signature and KeyAgreement"},
        {"8000930000", "0F9000", "APDU buffer and APDU object stores are refused (review #2)"},
        {"8000940000", "019000", "storing the install argument array is refused (review #2)"},
        {"8000AF0000", "019000", "ISOException.throwIt instance cannot be stored"},
        {"8000B20000", "079000", "EC, HMAC and RSA-CRT TRANSIENT_DESELECT keys work in the selected context"},
        {"8000B10000", "079000", "applet-own exception stays storable; APDU object refused in static and array"},
        {"8000B00000", "039000", "ServiceException and UtilException throwIt instances cannot be stored"},
        {"8000AE0000", "079000", "JCRE-owned CryptoException cannot be stored in a field, static or array"},
        {"8000A60000", "019000", "RSA Cipher refuses to run after clearKey and new components"},
        {"8000A40000", "019000", "Cipher holding the only key reference requests object deletion"},
        {"8000A50000", "019000", "Cipher key survives object deletion when only the Cipher holds it"},
        {"80CAFE0000", "6D00", "GP GET DATA reaches the selected applet (APDU-06)"},
        {"8050FE0000", "6D00", "INITIALIZE UPDATE reaches the selected applet (APDU-06)"},
        {"8000900000", "030000079000", "Util.setShort capacity, standalone write and rollback"},
        {"8000CF0000", "1F9000", "Util fills preserve atomic and non-atomic rollback boundaries"},
        {"8000D00000", "079000", "A-5 an array promoted inside an aborted transaction keeps its before-image and can be republished"},
        {"8000910000", "009000", "ECDSA accepts a transient EC private key"},
        {"8000920000", "01050203040506060102030405069000",
            "HMAC length change reuses storage and rolls back"},
    };
    for (String[] entry : cases) expectRaw(channel, entry[0], entry[1], entry[2]);
    expectRaw(channel, "80008E0000", "019000", "arm select() rejection");
    expectRaw(channel, "00A4040008" + hex(APPLET_AID), "6999",
        "select() throwing ISOException fails with 6999");
    exchange(channel, "SELECT_AFTER_REJECTED_SELECT",
        new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID, 256));
  }

  private static void expectTransactionArrayLength(CardChannel channel,
                                                  String description)
      throws Exception {
    byte[] data = probe(channel, 84);
    long length = data.length == 2 ? u16(data, 0) : -1;
    if (length != 32767) {
      throw new IllegalStateException(description + ": expected=32767 got=" +
          hex(data));
    }
    System.out.println("TEST:PASS " + description);
  }

  public static void main(String[] args) throws Exception {
    boolean resetOnly = args.length == 3 && "--reset-only".equals(args[2]);
    boolean probeOnly = args.length == 4 && "--probe-only".equals(args[2]);
    boolean preparePersistence = args.length == 3 &&
        "--prepare-persistence".equals(args[2]);
    boolean verifyPersistence = args.length == 3 &&
        "--verify-persistence".equals(args[2]);
    if ((args.length != 2 && !resetOnly && !probeOnly &&
         !preparePersistence && !verifyPersistence) ||
        !"--reader".equals(args[0]) ||
        (probeOnly && (Integer.parseInt(args[3]) < 1 ||
                       Integer.parseInt(args[3]) > 255))) {
      throw new IllegalArgumentException(
          "usage: JCSystemTransactionPhysicalProbe --reader <exact reader name> [--reset-only | --probe-only <P1> | --prepare-persistence | --verify-persistence]");
    }
    String requestedReader = args[1];
    List<CardTerminal> terminals =
        TerminalFactory.getDefault().terminals().list();
    CardTerminal target = null;
    for (CardTerminal terminal : terminals) {
      System.out.println("PCSC:READER " + terminal.getName());
      if (terminal.getName().equals(requestedReader)) target = terminal;
    }
    if (target == null) {
      throw new IllegalStateException("exact PC/SC reader not found: " +
          requestedReader);
    }

    Card card = target.connect("*");
    if (resetOnly) {
      System.out.println("PCSC:ATR " + hex(card.getATR().getBytes()));
      card.disconnect(true);
      System.out.println("PCSC:RESET_PASS reader=" + requestedReader);
      return;
    }
    try {
      System.out.println("PCSC:ATR " + hex(card.getATR().getBytes()));
      CardChannel channel = card.getBasicChannel();
      exchange(channel, "SELECT_TRANSACTION_PROBE",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID, 256));
      if (!probeOnly && !preparePersistence && !verifyPersistence) {
        expectByte(channel, 41, 0x00,
            "global Object[] retains and returns a same-package object");
        expectRaw(channel, "8000CD0000", "00010301019000",
            "persistent new PIN checks durably and abort rolls back its creation");
      }
      if (probeOnly) {
        if ("207".equals(args[3])) {
          expectRaw(channel, "8071CF0000", "71719000", "atomic persistent fill");
          expectRaw(channel, "8072CF0000", "72729000", "non-atomic persistent fill");
          expectRaw(channel, "8000CF0000", "1F9000",
              "Util fills preserve atomic and non-atomic rollback boundaries");
          return;
        }
        if ("208".equals(args[3])) {
          expectRaw(channel, "8000D00000", "079000",
              "A-5 an array promoted inside an aborted transaction keeps its before-image and can be republished");
          return;
        }
        // INV-03 native-only API (docs/plan_onlynative_inv03_20261220.md).
        if ("167".equals(args[3])) {
          expectRaw(channel, "8000A70000", "009000",
              "Cipher refuses after clearKey or setKey for DES, transient AES update, GCM, RSA-CRT");
          return;
        }
        if ("214".equals(args[3])) {
          expectRaw(channel, "8000D60000", "FFFF9000",
              "INV-03 Dispatcher, BasicService and RMIService natives with overrides and returned exceptions");
          return;
        }
        if ("213".equals(args[3])) {
          expectRaw(channel, "8000D50000", "3F009000",
              "INV-03 OneShot ILLEGAL_USE members, closed delegate and buildKeyWithSharedDomain");
          return;
        }
        if ("212".equals(args[3])) {
          expectRaw(channel, "8000D40000", "1F9000",
              "INV-03 Applet.install refuses with SW_FUNC_NOT_SUPPORTED via the shared ISOException");
          return;
        }
        if ("209".equals(args[3])) {
          expectRaw(channel, "8000D10000", "000101000503039000",
              "INV-03 OwnerPIN check, isValidated and reset use subclass validated-flag overrides");
          return;
        }
        if ("210".equals(args[3])) {
          expectRaw(channel, "8000D20000", "016A8101030201030355669000",
              "INV-03 throwIt reuses one runtime-owned instance and keeps the latest reason");
          return;
        }
        if ("211".equals(args[3])) {
          expectRaw(channel, "8000D30000", "3F9000",
              "INV-03 Util.arrayCopy overlap, atomic rollback, non-atomic persistence and bounds");
          return;
        }
        if ("144".equals(args[3])) {
          expectRaw(channel, "8000900000", "030000079000",
              "Util.setShort capacity, standalone write and rollback");
          return;
        }
        String[][] ownerPinCases = {
            {"102", "8000660000", "020301030101039000"},
            {"103", "8000670000", "00039000"},
            {"104", "8000680000", "0202000202039000"},
            {"105", "8000690000", "00029000"},
            {"106", "80006A0000", "00029000"},
            {"185", "8000B90000", "09019000"},
            {"186", "8000BA0000", "0103010301020000000000030003009000"},
            {"187", "8000BB0000", "000103019000"},
            {"205", "8000CD0000", "00010301019000"},
            {"188", "8000BC0000", "019000"},
            {"189", "8000BD0000", "00019000"},
            {"190", "8000BE0000", "00019000"},
        };
        for (String[] ownerPinCase : ownerPinCases) {
          if (args[3].equals(ownerPinCase[0])) {
            expectRaw(channel, ownerPinCase[1], ownerPinCase[2],
                "OwnerPIN lifecycle case " + args[3]);
            return;
          }
        }
        probe(channel, Integer.parseInt(args[3]));
        return;
      }
      if (preparePersistence) {
        expectByte(channel, 6, 0x33,
            "persistent field committed before board cycle");
        expectByte(channel, 7, 0x33,
            "persistent field is readable before board cycle");
        expectTransactionArrayLength(channel,
            "large persistent array length is readable before board cycle");
        System.out.println("TEST:PASS prepared_persistent_field_for_board_cycle");
        return;
      }
      if (verifyPersistence) {
        expectByte(channel, 7, 0x33,
            "persistent field survived Pico firmware cycle");
        expectTransactionArrayLength(channel,
            "large persistent array length survived firmware cycle");
        System.out.println(
            "TEST:PASS physical_persistent_field_survived_firmware_cycle");
        return;
      }

      expectByte(channel, 5, 0x11,
          "abort restores persistent applet field");
      expectByte(channel, 7, 0x11,
          "aborted persistent field remains restored");
      expectByte(channel, 6, 0x33,
          "commit preserves persistent applet field");
      expectByte(channel, 7, 0x33,
          "committed persistent field survives next APDU");
      byte[] copyBeyondCommitCapacity = probe(channel, 89);
      if (copyBeyondCommitCapacity.length != 2 ||
          (copyBeyondCommitCapacity[0] & 0xff) != 0x01 ||
          (copyBeyondCommitCapacity[1] & 0xff) != 0x5a) {
        throw new IllegalStateException(
            "non-atomic array copy must work beyond commit capacity and " +
            "survive abort: " + hex(copyBeyondCommitCapacity));
      }
      System.out.println(
          "TEST:PASS Util.arrayCopyNonAtomic exceeds commit capacity and survives abort");
      byte[] copyAbortSameArray = probe(channel, 90);
      if (copyAbortSameArray.length != 2 ||
          (copyAbortSameArray[0] & 0xff) != 0x43 ||
          (copyAbortSameArray[1] & 0xff) != 0x12) {
        throw new IllegalStateException(
            "same-array non-atomic copy rollback mismatch: " +
            hex(copyAbortSameArray));
      }
      System.out.println(
          "TEST:PASS Util.arrayCopyNonAtomic same-array transaction abort");
      byte[] copyAbortOtherArray = probe(channel, 91);
      if (copyAbortOtherArray.length != 2 ||
          (copyAbortOtherArray[0] & 0xff) != 0x11 ||
          (copyAbortOtherArray[1] & 0xff) != 0x54) {
        throw new IllegalStateException(
            "other-array non-atomic copy rollback mismatch: " +
            hex(copyAbortOtherArray));
      }
      System.out.println(
          "TEST:PASS Util.arrayCopyNonAtomic preserves separate non-atomic array");
      byte[] copyThenAtomicAbort = probe(channel, 92);
      if (copyThenAtomicAbort.length != 2 ||
          (copyThenAtomicAbort[0] & 0xff) != 0x63 ||
          (copyThenAtomicAbort[1] & 0xff) != 0x12) {
        throw new IllegalStateException(
            "non-atomic copy followed by atomic write rollback mismatch: " +
            hex(copyThenAtomicAbort));
      }
      System.out.println(
          "TEST:PASS Util.arrayCopyNonAtomic survives later atomic rollback");
      expectTransactionArrayLength(channel,
          "large persistent array length is readable");
      benchmarkPersistentArray(channel);
      benchmarkPersistentArrayLength(channel);
      benchmarkMethodCalls(channel);
      // CAPIN-04: process() plus 63 recursive frames is the 64-frame limit;
      // the 65th frame is rejected (6F00, no data), and the next APDU in
      // the same session recurses to the limit again.
      expectRaw(channel, "80007D3E00", "3F9000", "capin04_64_frames_usable");
      expectRaw(channel, "80007D3F00", "6F00", "capin04_65th_frame_rejected");
      expectRaw(channel, "80007D3E00", "3F9000", "capin04_64_frames_after_rejection");
      // RV-20261106-01: caller locals and root survive a VM exception four
      // frames down and a middle frame's ISOException, also after the
      // uncatchable 65-frame overflow in the same session.
      expectRaw(channel, "8000C60000", "0101019000", "rv01_caller_state_after_nested_errors");
      expectRaw(channel, "80007D3F00", "6F00", "rv01_frame_overflow_aborts_apdu");
      expectRaw(channel, "8000C60000", "0101019000", "rv01_caller_state_after_overflow");
      // CAPIN-09: itableswitch case and default selection across +/-32768.
      String[] intSwitch = {"0F", "01", "02", "03", "04", "0F"};
      for (int p2 = 0; p2 < intSwitch.length; p2++) {
        expectRaw(channel, String.format("8000C9%02X00", p2), intSwitch[p2] + "9000",
            "capin09_itableswitch_high_p2_" + p2);
        expectRaw(channel, String.format("8000CA%02X00", p2), intSwitch[p2] + "9000",
            "capin09_itableswitch_low_p2_" + p2);
      }
      // Daily review 2026-12-11 #3: uncaught ISOException subclasses with no,
      // a short (0x9000) or a reference field keep the inherited reason.
      for (int kind = 0; kind < 3; kind++) {
        expectRaw(channel, String.format("80009C%02X00", kind), "6A88",
            "iso_subclass_fields_kind" + kind);
        expectRaw(channel, "8000280000", "019000", "iso_subclass_next_apdu_kind" + kind);
      }

      byte[] overflow = probe(channel, 83);
      if (overflow.length != 2 || (overflow[0] & 0xff) != 3 ||
          (overflow[1] & 0xff) != 0x5a) {
        throw new IllegalStateException(
            "BUFFER_FULL must be catchable and leave the pre-test array byte unchanged: " +
            hex(overflow));
      }
      System.out.println(
          "TEST:PASS physical_BUFFER_FULL_catchable_and_write_rejected");

      card.disconnect(true);
      card = target.connect("*");
      System.out.println("PCSC:ATR_AFTER_RESET " + hex(card.getATR().getBytes()));
      channel = card.getBasicChannel();
      exchange(channel, "SELECT_AFTER_CCID_POWER_CYCLE",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID, 256));
      expectByte(channel, 7, 0x33,
          "persistent field survived CCID card power cycle");
      expectTransactionArrayLength(channel,
          "large persistent array survives CCID card power cycle");

      byte[] capacity = probe(channel, 10);
      if (capacity.length != 24) {
        throw new IllegalStateException("unexpected case 10 response length=" +
            capacity.length + " data=" + hex(capacity));
      }
      long max = u16(capacity, 18);
      long unused = u16(capacity, 20);
      long activeUnused = u16(capacity, 22);
      System.out.printf("JCSYSTEM:COMMIT_CAPACITY max=%d unused=%d " +
          "after_persistent_write=%d%n", max, unused, activeUnused);
      if (max == 0 || unused > max || activeUnused >= unused) {
        throw new IllegalStateException(
            "persistent field update did not reduce the active commit budget");
      }
      System.out.println("TEST:PASS physical_commit_capacity_consumption");
      expectByte(channel, 38, 0x01,
          "global array reference is rejected from instance fields");
      expectByte(channel, 39, 0x01,
          "global array reference is rejected from static fields");
      expectByte(channel, 40, 0x01,
          "global array reference is rejected from array components");
      expectByte(channel, 126, 0x01,
          "ArrayLogic exact and superclass catches preserve reasons");
      expectByte(channel, 40, 0x01, "next APDU after ArrayLogic exceptions");
      expectByte(channel, 127, 0x01,
          "non-atomic ArrayLogic writes survive overlapping atomic rollback");
      expectByte(channel, 128, 0x01,
          "non-atomic ArrayLogic short writes survive overlapping atomic rollback");
      expectByte(channel, 129, 0x01,
          "atomic ArrayLogic rejects over-capacity writes without mutation");
      expectByte(channel, 130, 0x01,
          "non-atomic ArrayLogic updates an oversized record without commit capacity");
      expectByte(channel, 132, 0x01,
          "non-atomic ArrayLogic int writes survive overlapping atomic rollback");
      // RV-20261106-36: a PC/SC card reset (CCID power-off/on) must not run
      // the applet's deselect(); it clears both transient classes, and the
      // next SELECT counts as a fresh select.
      expectByte(channel, 30, 0x01,
          "prepare CLEAR_ON_RESET and CLEAR_ON_DESELECT arrays before card reset");
      byte[] beforeReset = probe(channel, 55);
      card.disconnect(true);
      card = target.connect("*");
      channel = card.getBasicChannel();
      exchange(channel, "SELECT_AFTER_CALLBACK_RESET",
          new CommandAPDU(0x00, 0xA4, 0x04, 0x00, APPLET_AID, 256));
      byte[] afterReset = probe(channel, 55);
      if (beforeReset.length != 4 || afterReset.length != 4 ||
          (afterReset[0] & 0xff) != ((beforeReset[0] + 1) & 0xff) ||
          afterReset[1] != beforeReset[1] || afterReset[2] != 0 || afterReset[3] != 0) {
        throw new IllegalStateException("card reset invoked an applet lifecycle callback: before=" +
            hex(beforeReset) + " after=" + hex(afterReset));
      }
      System.out.println("TEST:PASS card reset skips applet deselect and selects afresh");
      expectByte(channel, 33, 0x03,
          "card reset clears CLEAR_ON_RESET and CLEAR_ON_DESELECT arrays");
      reviewFindingCases(channel);
      apiCases(channel);
      System.out.println("TEST:SUMMARY pass=" + (45 + API_CASES.length) + " fail=0");
    } finally {
      card.disconnect(false);
    }
  }
}
