package sio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.ISOException;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacard.security.Checksum;
import javacard.security.KeyAgreement;
import javacardx.crypto.Cipher;
import javacardx.security.SensitiveResult;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ClientApplet extends Applet {
  private static final byte[] SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  // Keep the alias field first so restoration exercises the persistent object
  // alias path before the canonical field has loaded its target reference.
  private Shareable retainedShareableAlias;
  private Shareable retainedShareable;
  private static Object[] retainedGlobalStatic;
  private static Object retainedPersistentAlias;
  private Object retainedSiblingAlias;
  private Object[] retainedSiblingArrayAlias;
  private Object[] retainedGlobalInstance;
  private static Object retainedGraphStatic;
  private Object retainedGraph;
  private Object retainedGraphAlias;
  private Object[] retainedGraphHolder;
  private byte graphStage;

  // SPEC INV-14: persistent target for the Util.arrayCopy/arrayFill rollback
  // check (G22 review).
  private byte[] atomicTarget;

  private void resetAtomicTarget() {
    atomicTarget[0] = 1;
    atomicTarget[1] = 2;
    atomicTarget[2] = 3;
    atomicTarget[3] = 4;
  }

  private boolean atomicTargetIsReset() {
    return atomicTarget[0] == 1 && atomicTarget[1] == 2 &&
        atomicTarget[2] == 3 && atomicTarget[3] == 4;
  }

  private ClientApplet() {
    atomicTarget = new byte[4];
    retainedGraphHolder = new Object[1];
    register();
  }

  // FLT-02: an applet entry point starts with SensitiveResult Unassigned.
  // Looking up a missing AID assigns the Object result null, which stays
  // assigned until the next entry point. Bit 0: select() saw Unassigned;
  // bit 1: deselect() did.
  private static final byte[] MISSING_AID = {0x01, 0x02, 0x03, 0x04, 0x05};
  private static short entryResetFlags;

  private static void assignNullResult() {
    JCSystem.lookupAID(MISSING_AID, (short) 0, (byte) MISSING_AID.length);
  }

  private static boolean nullResultAssigned() {
    try {
      SensitiveResult.assertEquals((Object) null);
      return true;
    } catch (SecurityException unassigned) {
      return false;
    }
  }

  public boolean select() {
    if ((entryResetFlags & 1) == 0 && !nullResultAssigned()) {
      entryResetFlags |= 1;
    }
    assignNullResult();
    return true;
  }

  public void deselect() {
    if ((entryResetFlags & 2) == 0 && !nullResultAssigned()) {
      entryResetFlags |= 2;
    }
    assignNullResult();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ClientApplet();
  }

  private short checkSensitiveResult(Probe probe) {
    short copied = probe.sensitiveCopy();
    try {
      SensitiveResult.assertEquals(copied);
      return copied == 2 ? (short)0x6A28 : (short)0x6A29;
    } catch (SecurityException missingSensitiveResult) {
      return (short)0x6A2A;
    }
  }

  private short checkFailedSensitiveResult(Probe probe) {
    short result = probe.sensitiveFailedCopy();
    if (result != (short)0x0123) return (short)0x6A2C;
    try {
      SensitiveResult.assertEquals((short)0x0123);
      return (short)0x6A2D;
    } catch (SecurityException correctlyUnassigned) {
      return (short)0x6A2B;
    }
  }

  private short checkSensitiveAIDResults(Probe probe) {
    return probe.sensitiveAIDResults();
  }

  private short checkSensitiveAtomicUtilResults(Probe probe) {
    short marker = probe.sensitiveAtomicUtilResults();
    if (marker != (short) 0x6A3D) return marker;
    try {
      SensitiveResult.assertEquals((short) 1);
      return marker;
    } catch (SecurityException missingAtomicUtilResult) {
      return (short) 0x6A44;
    }
  }

  private short checkSensitiveResultReset(Probe probe) {
    short copied = probe.sensitiveCopy();
    try {
      SensitiveResult.assertEquals(copied);
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A45;
    }
    SensitiveResult.reset();
    try {
      SensitiveResult.assertEquals(copied);
      return (short) 0x6A46;
    } catch (SecurityException correctlyReset) {
      return (short) 0x6A3E;
    }
  }

  private short checkSensitiveJCSystemResults() {
    AID server = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                    (byte) SERVICE_AID.length);
    if (server == null) return (short) 0x6A8C;
    try {
      SensitiveResult.assertEquals(server);
    } catch (SecurityException missingLookupResult) {
      return (short) 0x6A8D;
    }
    Shareable shareable = JCSystem.getAppletShareableInterfaceObject(
        server, (byte) 0x5A);
    if (shareable == null) return (short) 0x6A8E;
    try {
      SensitiveResult.assertEquals(shareable);
    } catch (SecurityException missingShareableResult) {
      return (short) 0x6A8F;
    }
    Shareable denied = JCSystem.getAppletShareableInterfaceObject(
        server, (byte) 0x5B);
    if (denied != null) return (short) 0x6A92;
    try {
      SensitiveResult.assertEquals(denied);
      return (short) 0x6A8B;
    } catch (SecurityException missingNullResult) {
      return (short) 0x6A93;
    }
  }

  private short checkSensitiveGlobalArrayResult(Probe probe) {
    byte[] value = probe.sensitiveGlobalArrayResult();
    if (value == null || value.length != 1 ||
        value[0] != (byte) 0x6D) {
      return (short) 0x6A71;
    }
    try {
      SensitiveResult.assertEquals(value);
      return (short) 0x6A70;
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A72;
    }
  }

  private short checkPreservedSensitiveAID(Probe probe) {
    AID own = JCSystem.getAID();
    short marker = probe.noSensitiveApi();
    if (marker != (short)0x6A33) return (short)0x6A34;
    try {
      SensitiveResult.assertEquals(own);
      return (short)0x6A35;
    } catch (SecurityException resultWasNotPreserved) {
      return (short)0x6A36;
    }
  }

  private Object sioExceptionStore;

  // FW-28/SHR-07: JCRE-owned exceptions stay unstorable across SIO.
  // A: the exception of an uncaught service throw, received by the client.
  // B: the client's own JCRE exception passed to the service (6A74 refused).
  private short checkJcreExceptionAcrossSio(Probe probe) {
    try {
      probe.throwCryptoException();
      return (short) 0x6A71;
    } catch (CryptoException received) {
      try {
        sioExceptionStore = received;
        sioExceptionStore = null;
        return (short) 0x6A72;
      } catch (SecurityException refused) {
        // expected
      }
    }
    try {
      ISOException.throwIt((short) 0x6A80);
    } catch (ISOException own) {
      return probe.retainJcreException(own);
    }
    return (short) 0x6A73;
  }

  private short checkSioExceptionPropagation(Probe probe) {
    try {
      probe.throwCryptoException();
      return (short) 0x6A60;
    } catch (CryptoException expected) {
      if (expected.getReason() != (short) 0x1234) return (short) 0x6A61;
    } catch (SecurityException substitutedException) {
      return (short) 0x6A62;
    }

    try {
      probe.throwArrayIndexOutOfBoundsException();
      return (short) 0x6A63;
    } catch (ArrayIndexOutOfBoundsException expected) {
      // Preserve the concrete subclass through the SIO boundary.
    } catch (IndexOutOfBoundsException wrongSubclass) {
      return (short) 0x6A64;
    } catch (SecurityException substitutedException) {
      return (short) 0x6A65;
    }

    return probe.exerciseWide(0x12345678) == 0x76543210
        ? (short) 0x6A66 : (short) 0x6A67;
  }

  private short checkSensitiveDigestResult(Probe probe) {
    short outputLength = probe.sensitiveDigestResult();
    try {
      SensitiveResult.assertEquals(outputLength);
      return outputLength == 32 ? (short)0x6A37 : (short)0x6A38;
    } catch (SecurityException missingSensitiveResult) {
      return (short)0x6A39;
    }
  }

  private short checkFailedSensitiveDigest(Probe probe) {
    AID own = JCSystem.getAID();
    short marker = probe.sensitiveDigestFailure();
    if (marker != (short)0x6A3D) return (short)0x6A3E;
    try {
      SensitiveResult.assertEquals(own);
      return (short)0x6A3F;
    } catch (SecurityException correctlyUnassigned) {
      return (short)0x6A40;
    }
  }

  private short checkSensitiveCipherResult(Probe probe) {
    short outputLength = probe.sensitiveCipherResult();
    try {
      SensitiveResult.assertEquals(outputLength);
      return outputLength == 16 ? (short)0x6A42 : (short)0x6A43;
    } catch (SecurityException missingSensitiveResult) {
      return (short)0x6A44;
    }
  }

  private short checkSensitiveSignatureResult(Probe probe) {
    short result = probe.sensitiveSignatureResult();
    if (result != 1) return result;
    try {
      SensitiveResult.assertTrue();
      return result == 1 ? (short)0x6A50 : (short)0x6A51;
    } catch (SecurityException missingSensitiveResult) {
      return (short)0x6A52;
    }
  }

  private short checkSensitiveSignatureMismatchResult(Probe probe) {
    short result = probe.sensitiveSignatureMismatchResult();
    if (result != 1) return (short)0x6A55;
    try {
      SensitiveResult.assertFalse();
      return (short)0x6A56;
    } catch (SecurityException missingFalseResult) {
      return (short)0x6A57;
    }
  }

  // Review findings (docs/review_claude_20261127.md), INS 0x70, 0x71, 0x73, 0x74.
  private static byte exceptionCode(Probe probe, byte which) {
    try {
      if (which == 0) probe.throwIso((short) 0x6A88);
      if (which == 1) probe.throwIso((short) 0x9000);
      if (which == 2) probe.raiseVmArrayIndex();
      if (which == 3) probe.raiseNativeCrypto();
      return 1; // returned normally
    } catch (ISOException iso) {
      short expected = which == 0 ? (short) 0x6A88 : (short) 0x9000;
      return which <= 1 && iso.getReason() == expected ? (byte) 0 : (byte) 2;
    } catch (ArrayIndexOutOfBoundsException index) {
      return which == 2 ? (byte) 0 : (byte) 2;
    } catch (CryptoException crypto) {
      return which == 3 && crypto.getReason() == CryptoException.NO_SUCH_ALGORITHM
          ? (byte) 0 : (byte) 2;
    } catch (SecurityException substituted) {
      return 3;
    } catch (RuntimeException other) {
      return 2;
    }
  }

  private static short reviewCase(byte ins, Probe probe) {
    if (ins == 0x70) {
      Registry.put(new byte[] {0x5C});
      short result = probe.readRegistryArray();
      Registry.put(null);
      return result;
    }
    if (ins == 0x71) {
      Registry.put(new byte[1]);
      boolean filled = probe.registryIsEmpty();
      Registry.put(null);
      boolean cleared = probe.registryIsEmpty();
      return (short) (0x7300 | (filled ? 2 : 0) | (cleared ? 1 : 0));
    }
    if (ins == 0x73) return probe.touchDeselectTransient();
    if (ins == 0x75) {
      Registry.put(new byte[] {0x5C});
      short result = probe.collideRegistryArray();
      Registry.put(null);
      return result;
    }
    if (ins == 0x76) {
      probe.putRegistryArray();
      short result;
      try {
        result = (short) (0x7B00 | (((byte[]) Registry.get())[0] & 0x7F) | 0x80);
      } catch (SecurityException expected) {
        result = (short) 0x7B01;
      } catch (NullPointerException missing) {
        result = (short) 0x7B02;
      } catch (ClassCastException wrongObject) {
        result = (short) 0x7B03;
      }
      Registry.put(null);
      return result;
    }
    if (ins == 0x77) {
      // N1 (RTK-05): the caller-side copy of a server exception is created
      // inside this transaction, so it must read as null after the abort.
      RuntimeException kept = null;
      JCSystem.beginTransaction();
      try {
        probe.throwSecurityException();
      } catch (RuntimeException caught) {
        kept = caught;
      }
      JCSystem.abortTransaction();
      return kept == null ? (short) 0x7C01 : (short) 0x7C00;
    }
    if (ins == 0x78) {
      Object[] global = (Object[]) JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
      byte[] privateValue = new byte[] {0x5C};
      Registry.globalPut(global, privateValue);
      if (Registry.globalGet(global) != privateValue) return (short) 0x7D05;
      short result = probe.readLibraryGlobalArray(global);
      global[0] = null;
      return result;
    }
    short codes = 0x7500;
    for (byte which = 0; which < 4; which++) {
      codes |= (short) (exceptionCode(probe, which) << (2 * (3 - which)));
    }
    return codes;
  }

  // 0 null, 1 exact Object[2]{byte[2]=5A6B, byte[1]=43}, 2 wrong,
  // 3 cross-owner denial, 4 other runtime failure.
  private byte graphState(Object value) {
    if (value == null) return 0;
    try {
      Object[] graph = (Object[]) value;
      byte[] persistent = (byte[]) graph[0];
      byte[] transientLeaf = (byte[]) graph[1];
      return graph.length == 2 && persistent.length == 2 &&
             persistent[0] == (byte) 0x5A && persistent[1] == (byte) 0x6B &&
             transientLeaf.length == 1 && transientLeaf[0] == (byte) 0x43
          ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private byte transientLeafState(Object value) {
    if (value == null) return 0;
    try {
      byte[] leaf = (byte[]) value;
      return leaf.length == 1 && leaf[0] == (byte) 0x43 ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private void graphLifecycle(APDU apdu, Probe probe, boolean commit) {
    graphStage = 1;
    retainedGraphStatic = null;
    retainedGraph = null;
    retainedGraphAlias = null;
    retainedGraphHolder[0] = null;
    Registry.put(null);
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
    byte setup = 0;
    graphStage = 2;
    JCSystem.beginTransaction();
    Object[] graph = new Object[2];
    byte[] persistent = new byte[] {(byte) 0x5A, (byte) 0x6B};
    byte[] transientLeaf = JCSystem.makeTransientByteArray(
        (short) 1, JCSystem.CLEAR_ON_RESET);
    transientLeaf[0] = (byte) 0x43;
    graph[0] = persistent;
    graph[1] = transientLeaf;
    graphStage = 3;
    global[0] = graph;
    global[1] = transientLeaf;
    graphStage = 4;
    retainedGraphStatic = graph;
    retainedGraph = graph;
    retainedGraphAlias = graph;
    retainedGraphHolder[0] = graph;
    try {
      graphStage = 5;
      Registry.put(graph);
      if (Registry.get() == graph) setup |= 1;
    } catch (SecurityException denied) {
      setup |= 2;
    }
    if (graph != null && persistent.length == 2 && transientLeaf.length == 1) setup |= 4;
    if (global[0] == graph && global[1] == transientLeaf) setup |= 8;
    if (retainedGraph == graph && retainedGraphStatic == graph &&
        retainedGraphHolder[0] == graph) setup |= 16;
    graphStage = 6;
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();

    graphStage = 7;
    byte[] buffer = apdu.getBuffer();
    buffer[0] = setup;
    buffer[1] = (byte) ((graph != null ? 1 : 0) |
                        (retainedGraph != null ? 2 : 0) |
                        (retainedGraphStatic != null ? 4 : 0) |
                        (Registry.get() != null ? 8 : 0) |
                        (global[0] != null ? 16 : 0) |
                        (retainedGraphHolder[0] != null ? 32 : 0));
    buffer[2] = graphState(graph);
    buffer[3] = graphState(retainedGraph);
    buffer[4] = graphState(retainedGraphStatic);
    buffer[5] = graphState(Registry.get());
    buffer[6] = graphState(global[0]);
    buffer[7] = transientLeafState(global[1]);
    buffer[8] = graphState(retainedGraphHolder[0]);
    buffer[9] = (byte) ((retainedGraphAlias == retainedGraph ? 1 : 0) |
                        (retainedGraphStatic == retainedGraph ? 2 : 0) |
                        (Registry.get() == retainedGraph ? 4 : 0));
    buffer[10] = retainedGraph == null ? 0 :
        (byte) probe.inspectGraph((Object[]) retainedGraph);
    buffer[11] = JCSystem.isObjectDeletionSupported() ? (byte) 1 : (byte) 0;
    graphStage = 8;
    JCSystem.requestObjectDeletion();
    apdu.setOutgoingAndSend((short) 0, (short) 12);
  }

  private void graphReuse(APDU apdu, Probe probe) {
    Object[] replacements = new Object[16];
    boolean allAllocated = true;
    boolean allDistinct = true;
    for (short index = 0; index < (short) replacements.length; index++) {
      Object[] replacement = new Object[2];
      byte[] leaf = new byte[] {(byte) index, (byte) (index + 1), (byte) 0x7E};
      replacement[0] = leaf;
      replacement[1] = new byte[1];
      replacements[index] = replacement;
      if (replacement == null || leaf.length != 3) allAllocated = false;
      if (retainedGraph == replacement || retainedGraphStatic == replacement ||
          Registry.get() == replacement) allDistinct = false;
    }
    byte[] buffer = apdu.getBuffer();
    buffer[0] = (byte) replacements.length;
    buffer[1] = (byte) ((allAllocated ? 1 : 0) | (allDistinct ? 2 : 0));
    buffer[2] = graphState(retainedGraph);
    buffer[3] = graphState(retainedGraphStatic);
    buffer[4] = graphState(Registry.get());
    buffer[5] = graphState(retainedGraphHolder[0]);
    buffer[6] = (byte) ((retainedGraphAlias == retainedGraph ? 1 : 0) |
                        (retainedGraphStatic == retainedGraph ? 2 : 0) |
                        (Registry.get() == retainedGraph ? 4 : 0));
    buffer[7] = retainedGraph == null ? 0 :
        (byte) probe.inspectGraph((Object[]) retainedGraph);
    JCSystem.requestObjectDeletion();
    apdu.setOutgoingAndSend((short) 0, (short) 8);
  }

  private void nestedLifecycle(APDU apdu, Probe probe, boolean commit) {
    JCSystem.beginTransaction();
    short stored = probe.nestedStoreCreatedObject();
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();
    byte[] buffer = apdu.getBuffer();
    buffer[0] = (byte) stored;
    buffer[1] = (byte) ((probe.nestedCreatedObjectIsNull() ? 0 : 1) |
                        (commit ? 2 : 0));
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }

  public void process(APDU apdu) {
    if (selectingApplet()) {
      return;
    }
    byte[] buffer = apdu.getBuffer();
    if (buffer[1] == 0x42) {
      retainedPersistentAlias = this;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x72;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x43) {
      retainedPersistentAlias = null;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x73;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x44) {
      retainedSiblingAlias = retainedPersistentAlias;
      retainedPersistentAlias = null;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x74;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x45) {
      retainedSiblingAlias = null;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x75;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x46) {
      retainedSiblingArrayAlias = new Object[1];
      retainedSiblingArrayAlias[0] = retainedPersistentAlias;
      retainedPersistentAlias = null;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x76;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x47) {
      if (retainedSiblingArrayAlias != null) {
        retainedSiblingArrayAlias[0] = null;
      }
      retainedSiblingArrayAlias = null;
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0x77;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x4D) {
      // G28 / JCRE 7.6.3: references to objects created inside an aborted
      // transaction become null, transient arrays included.
      JCSystem.beginTransaction();
      byte[] created = JCSystem.makeTransientByteArray((short) 1,
                                                       JCSystem.CLEAR_ON_DESELECT);
      Object plain = new Object();
      JCSystem.abortTransaction();
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) (0xA0 | (created == null ? 0 : 1) |
                          (plain == null ? 0 : 2));
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x48) {
      entryResetFlags = 0;
      assignNullResult();
      short marker = nullResultAssigned() ? (short) 0x6A60 : (short) 0x6A6F;
      buffer[0] = (byte) (marker >> 8);
      buffer[1] = (byte) marker;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x49) {
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) (0x60 | entryResetFlags);
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x3C) {
      short result = checkSensitiveJCSystemResults();
      buffer[0] = (byte) (result >> 8);
      buffer[1] = (byte) result;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x55) {
      // Util.arrayCopy and Util.arrayFill into a persistent array are undone
      // by abortTransaction (SPEC INV-14). Bit 0: arrayCopy survived the
      // abort; bit 1: arrayFill survived.
      byte[] source = {9, 9, 9, 9};
      resetAtomicTarget();
      JCSystem.beginTransaction();
      Util.arrayCopy(source, (short) 0, atomicTarget, (short) 0, (short) 4);
      JCSystem.abortTransaction();
      boolean copySurvived = !atomicTargetIsReset();
      resetAtomicTarget();
      JCSystem.beginTransaction();
      Util.arrayFill(atomicTarget, (short) 0, (short) 4, (byte) 7);
      JCSystem.abortTransaction();
      boolean fillSurvived = !atomicTargetIsReset();
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) 0xD0;
      if (copySurvived) buffer[1] |= (byte) 1;
      if (fillSurvived) buffer[1] |= (byte) 2;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x51) {
      // G28 / JCRE 7.6.3: crypto objects from getInstance inside an aborted
      // transaction must become null. Reports the created mask, then the
      // survivor mask.
      JCSystem.beginTransaction();
      MessageDigest digest = null;
      Signature signature = null;
      Cipher cipher = null;
      RandomData random = null;
      Checksum checksum = null;
      KeyAgreement agreement = null;
      // Unsupported algorithms leave the local null; every call is tried.
      try { digest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false); }
      catch (CryptoException unsupported) { }
      try { signature = Signature.getInstance(Signature.ALG_AES_MAC_128_NOPAD, false); }
      catch (CryptoException unsupported) { }
      try { cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false); }
      catch (CryptoException unsupported) { }
      try { random = RandomData.getInstance(RandomData.ALG_KEYGENERATION); }
      catch (CryptoException unsupported) { }
      try { checksum = Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, false); }
      catch (CryptoException unsupported) { }
      try { agreement = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false); }
      catch (CryptoException unsupported) { }
      short created = 0;
      if (digest != null) created |= 1;
      if (signature != null) created |= 2;
      if (cipher != null) created |= 4;
      if (random != null) created |= 8;
      if (checksum != null) created |= 16;
      if (agreement != null) created |= 32;
      JCSystem.abortTransaction();
      short survivors = 0;
      if (digest != null) survivors |= 1;
      if (signature != null) survivors |= 2;
      if (cipher != null) survivors |= 4;
      if (random != null) survivors |= 8;
      if (checksum != null) survivors |= 16;
      if (agreement != null) survivors |= 32;
      buffer[0] = (byte) created;
      buffer[1] = (byte) survivors;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x50) {
      // G29: aborting a transaction in which the server allocated must not
      // null the client's own, unrelated references that happen to share
      // the server object's handle number. Reports 0x6D00 | wrongly nulled.
      Object[] mine = JCSystem.makeTransientObjectArray((short) 64,
                                                        JCSystem.CLEAR_ON_RESET);
      for (short index = 0; index < (short) 64; index++) {
        mine[index] = new Object();
      }
      Object local0 = new Object();
      Object local1 = new Object();
      Object local2 = new Object();
      Object local3 = new Object();
      Probe probe = (Probe) JCSystem.getAppletShareableInterfaceObject(
          JCSystem.lookupAID(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length),
          (byte) 0x5A);
      JCSystem.beginTransaction();
      probe.storeCreatedObject();
      JCSystem.abortTransaction();
      short nulled = 0;
      for (short index = 0; index < (short) 64; index++) {
        if (mine[index] == null) nulled++;
      }
      if (local0 == null) nulled++;
      if (local1 == null) nulled++;
      if (local2 == null) nulled++;
      if (local3 == null) nulled++;
      buffer[0] = (byte) 0x6D;
      buffer[1] = (byte) nulled;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x4F) {
      // G28 / JCRE 7.6.3: a key built inside an aborted transaction must
      // become null. 6AC1: the reference survived the abort.
      JCSystem.beginTransaction();
      Key built = KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128,
                                      false);
      JCSystem.abortTransaction();
      buffer[0] = (byte) 0x6A;
      buffer[1] = (byte) (0xC0 | (built == null ? 0 : 1));
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] == 0x4E) {
      // G28 / JCRE 7.6.3 across SIO: the server creates an object inside the
      // client's transaction and keeps it in its own transient Object[];
      // after the abort that entry must be null. 6AB2: the store did not
      // happen; 6AB1: the reference survived the abort.
      Probe probe = (Probe) JCSystem.getAppletShareableInterfaceObject(
          JCSystem.lookupAID(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length),
          (byte) 0x5A);
      JCSystem.beginTransaction();
      probe.storeCreatedObject();
      boolean stored = !probe.createdObjectIsNull();
      JCSystem.abortTransaction();
      short marker = (short) (0x6AB0 | (stored ? 0 : 2) |
                              (probe.createdObjectIsNull() ? 0 : 1));
      buffer[0] = (byte) (marker >> 8);
      buffer[1] = (byte) marker;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] >= 0x79 && buffer[1] <= 0x7C) {
      Probe probe = (Probe) JCSystem.getAppletShareableInterfaceObject(
          JCSystem.lookupAID(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length),
          (byte) 0x5A);
      if (buffer[1] == 0x79) {
        graphStage = 0;
        try {
          graphLifecycle(apdu, probe, buffer[2] == 1);
        } catch (SecurityException denied) {
          buffer[0] = (byte) 0xEE; buffer[1] = graphStage; buffer[2] = 1;
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        } catch (ArrayStoreException wrong) {
          buffer[0] = (byte) 0xEE; buffer[1] = graphStage; buffer[2] = 2;
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        } catch (NullPointerException wrong) {
          buffer[0] = (byte) 0xEE; buffer[1] = graphStage; buffer[2] = 3;
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        } catch (ClassCastException wrong) {
          buffer[0] = (byte) 0xEE; buffer[1] = graphStage; buffer[2] = 4;
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        } catch (RuntimeException wrong) {
          buffer[0] = (byte) 0xEE; buffer[1] = graphStage; buffer[2] = 5;
          apdu.setOutgoingAndSend((short) 0, (short) 3);
        }
      }
      if (buffer[1] == 0x7A) graphReuse(apdu, probe);
      if (buffer[1] == 0x7B) nestedLifecycle(apdu, probe, false);
      if (buffer[1] == 0x7C) nestedLifecycle(apdu, probe, true);
      return;
    }
    if (buffer[1] >= 0x70 && buffer[1] <= 0x78) {
      Probe probe = (Probe) JCSystem.getAppletShareableInterfaceObject(
          JCSystem.lookupAID(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length),
          (byte) 0x5A);
      short result = reviewCase(buffer[1], probe);
      buffer[0] = (byte) (result >> 8);
      buffer[1] = (byte) result;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    boolean denial_probe = buffer[1] == 0x11;
    Shareable shareable;
    if (buffer[1] == 0x16 || buffer[1] == 0x18 || buffer[1] == 0x19) {
      shareable = buffer[1] == 0x19
          ? retainedShareableAlias : retainedShareable;
    } else {
      AID server = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                      (byte) SERVICE_AID.length);
      shareable = JCSystem.getAppletShareableInterfaceObject(
          server, denial_probe ? (byte) 0x5B : (byte) 0x5A);
    }
    short result;
    if (denial_probe) {
      result = shareable == null ? (short) 0x6A01 : (short) 0x6A02;
    } else if (buffer[1] == 0x52) {
      result = shareable != null &&
                       ((Probe) shareable).probeTransientAllocationDuringSio() ==
                           (short) 0x6A52
                   ? (short) 0x6A52
                   : (short) 0x6A53;
    } else if (buffer[1] == 0x4B) {
      result = shareable != null &&
                       ((Probe) shareable).isAppletActiveDuringSio() ==
                           (short) 0x6A4B
                   ? (short) 0x6A4B
                   : (short) 0x6A4C;
    } else if (buffer[1] == 0x4C) {
      byte[] foreignReference = new byte[1];
      Object returned = ((Probe) shareable)
          .dupXForeignReferenceProbe(foreignReference);
      result = returned == foreignReference
          ? (short) 0x6A7B : (short) 0x6A7C;
    } else if (buffer[1] == 0x53) {
      try {
        byte[] local = JCSystem.makeTransientByteArray(
            (short) 1, JCSystem.CLEAR_ON_DESELECT);
        result = local != null &&
                         JCSystem.isTransient(local) ==
                             JCSystem.CLEAR_ON_DESELECT
                     ? (short) 0x6A54
                     : (short) 0x6A55;
      } catch (SystemException unexpected) {
        result = (short) 0x6A56;
      }
    } else if (buffer[1] == 0x15) {
      retainedShareable = shareable;
      retainedShareableAlias = shareable;
      result = shareable == null ? (short) 0x6A11 : (short) 0x6A10;
    } else if (shareable == null) {
      result = (short) 0x6A04;
    } else if (buffer[1] == 0x31) {
      result = ((Probe)shareable).retainShareableReference(retainedShareable);
    } else if (buffer[1] == 0x3F) {
      result = ((Probe)shareable).rejectIncompatibleShareableReference(this);
    } else if (buffer[1] == 0x1A) {
      Probe probe = (Probe) shareable;
      result = probe.inspectPrivateArray(new byte[] { 0x33 });
    } else if (buffer[1] == 0x1B) {
      Probe probe = (Probe) shareable;
      Object[] global = (Object[])JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short)1);
      global[0] = this;
      boolean staticRejected = false;
      boolean instanceRejected = false;
      boolean arrayRejected = false;
      try {
        retainedGlobalStatic = global;
      } catch (SecurityException expected) {
        staticRejected = true;
      }
      try {
        retainedGlobalInstance = global;
      } catch (SecurityException expected) {
        instanceRejected = true;
      }
      try {
        Object[] sink = new Object[1];
        sink[0] = global;
      } catch (SecurityException expected) {
        arrayRejected = true;
      }
      short foreignResult = probe.inspectGlobalReference(global);
      result = staticRejected && instanceRejected && arrayRejected &&
                       foreignResult == (short)0x6B31
                   ? (short)0x6B33
                   : (short)0x6B34;
    } else if (buffer[1] == 0x1C) {
      byte[] original = new byte[] { 0x2A };
      byte[] returned = ((Probe) shareable).echoArray(original);
      result = returned == original && returned[0] == 0x2A
          ? (short) 0x6A20 : (short) 0x6A21;
    } else if (buffer[1] == 0x1D) {
      Probe probe = (Probe) shareable;
      byte[] original = new byte[] { 0x2B };
      boolean sameForeignReference =
          probe.sameReferences(original, original);
      boolean sameNullReference = probe.sameReferences(null, null);
      result = sameForeignReference && sameNullReference
          ? (short) 0x6A22 : (short) 0x6A23;
    } else if (buffer[1] == 0x1E) {
      Probe probe = (Probe) shareable;
      byte[] original = new byte[] { 0x2C };
      short castResult = probe.inspectForeignCast(original);
      short instanceofResult = probe.inspectForeignInstanceof(original);
      result = castResult == (short)0x6B32 &&
                       instanceofResult == (short)0x6B32
                   ? (short)0x6A24
                   : (short)0x6A25;
    } else if (buffer[1] == 0x1F) {
      Probe probe = (Probe) shareable;
      short nativeResult = probe.inspectPrivateArrayNative(
          new byte[] { 0x2D });
      result = nativeResult == (short)0x6B37
          ? (short)0x6A26 : (short)0x6A27;
    } else if (buffer[1] == 0x20) {
      Probe probe = (Probe) shareable;
      Object[] global = (Object[])JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short)2);
      global[0] = this;
      global[1] = new byte[] { 0x5C };
      result = probe.retainForeignReference(global);
      global[0] = null;
      global[1] = null;
    } else if (buffer[1] == 0x6E) {
      // The server context must not be able to use the client's OneShot;
      // the client (owner) still can.
      javacard.security.MessageDigest.OneShot digest =
          javacard.security.MessageDigest.OneShot.open(
              javacard.security.MessageDigest.ALG_SHA_256);
      short foreign = ((Probe) shareable).inspectForeignOneShot(digest);
      result = foreign == (short) 0x6A4B &&
                       digest.getAlgorithm() ==
                           javacard.security.MessageDigest.ALG_SHA_256
                   ? (short) 0x6A6E
                   : foreign;
      digest.close();
      digest = null;
    } else if (buffer[1] == 0x4A) {
      result = ((Probe) shareable).clearRetainedForeignReferences();
    } else if (buffer[1] == 0x2E) {
      byte[] retained = (byte[])
          ((Probe) shareable).getRetainedForeignArray();
      result = retained != null && retained.length == 1 &&
                       retained[0] == 0x5C
                   ? (short)0x6A2E
                   : (short)0x6A2F;
    } else if (buffer[1] == 0x2F) {
      Probe probe = (Probe) shareable;
      Object[] global = (Object[])JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short)1);
      global[0] = this;
      short staticResult = probe.inspectGlobalReference(global);
      global[0] = null;
      result = staticResult == (short)0x6B36 &&
                       probe.retainedForeignArrayIsNull()
                   ? (short)0x6A6E : (short)0x6A6F;
    } else if (buffer[1] == 0x40) {
      ((Probe) shareable).clearRetainedForeignArray();
      result = (short) 0x6A70;
    } else if (buffer[1] == 0x41) {
      result = ((Probe) shareable).retainedForeignArrayIsEmpty()
          ? (short) 0x6A6E : (short) 0x6A6F;
    } else if (buffer[1] == 0x21) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveResult(probe);
    } else if (buffer[1] == 0x22) {
      Probe probe = (Probe) shareable;
      result = checkFailedSensitiveResult(probe);
    } else if (buffer[1] == 0x23) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveAIDResults(probe);
    } else if (buffer[1] == 0x24) {
      Probe probe = (Probe) shareable;
      result = checkPreservedSensitiveAID(probe);
    } else if (buffer[1] == 0x25) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveDigestResult(probe);
    } else if (buffer[1] == 0x26) {
      Probe probe = (Probe) shareable;
      result = checkFailedSensitiveDigest(probe);
    } else if (buffer[1] == 0x27) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveCipherResult(probe);
    } else if (buffer[1] == 0x28) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveSignatureResult(probe);
    } else if (buffer[1] == 0x29) {
      Probe probe = (Probe) shareable;
      result = checkSensitiveSignatureMismatchResult(probe);
    } else if (buffer[1] == 0x2A) {
      Probe probe = (Probe) shareable;
      short marker = probe.sensitiveObjectResult();
      if (marker != (short)0x6A57) {
        result = (short)0x6A58;
      } else {
        try {
          SensitiveResult.assertEquals(this);
          result = (short)0x6A58;
        } catch (SecurityException foreignOwnerCollision) {
          result = (short)0x6A59;
        }
      }
    } else if (buffer[1] == 0x58) {
      result = ((Probe) shareable).useDeselectKeysNative();
    } else if (buffer[1] == 0x57) {
      result = ((Probe) shareable).touchDeselectTransientNative();
    } else if (buffer[1] == 0x56) {
      result = checkJcreExceptionAcrossSio((Probe) shareable);
    } else if (buffer[1] == 0x2B) {
      result = checkSioExceptionPropagation((Probe) shareable);
    } else if (buffer[1] == 0x2C) {
      result = ((Probe) shareable).inspectInheritedInterfaces();
    } else if (buffer[1] == 0x2D) {
      result = ((Probe) shareable).validateNonAtomicUtil();
    } else if (buffer[1] == 0x30) {
      result = checkSensitiveGlobalArrayResult((Probe) shareable);
    } else if (buffer[1] == 0x32) {
      result = ((Probe) shareable).sensitiveKeyBuilderResult();
    } else if (buffer[1] == 0x33) {
      result = ((Probe) shareable).sensitiveFailedKeyBuilderResult();
    } else if (buffer[1] == 0x34) {
      result = ((Probe) shareable).rejectForeignException(new RuntimeException());
    } else if (buffer[1] == 0x36) {
      result = ((Probe) shareable).sensitivePinResults();
    } else if (buffer[1] == 0x38) {
      result = ((Probe) shareable).sensitivePinVirtualResults();
    } else if (buffer[1] == 0x37) {
      result = ((Probe) shareable).sensitiveOwnerPinXResults();
    } else if (buffer[1] == 0x39) {
      result = ((Probe) shareable).sensitiveRandomDataResults();
    } else if (buffer[1] == 0x3A) {
      result = ((Probe) shareable).sensitiveArrayCapabilityResults();
    } else if (buffer[1] == 0x3B) {
      result = ((Probe) shareable).sensitiveAIDResults();
    } else if (buffer[1] == 0x3D) {
      result = checkSensitiveAtomicUtilResults((Probe) shareable);
    } else if (buffer[1] == 0x3E) {
      result = checkSensitiveResultReset((Probe) shareable);
    } else if (buffer[1] == 0x16) {
      try {
        AID callerAID = JCSystem.getAID();
        Probe probe = (Probe) shareable;
        result = probe.exercise((byte) 0xA5, (short) 0x1234, (short) 0x2345,
                                callerAID, null);
      } catch (SecurityException staleProxy) {
        result = (short) 0x6A0A;
      }
    } else if (buffer[1] == 0x13) {
      Probe probe = (Probe) shareable;
      int wide = probe.exerciseWide(0x12345678);
      buffer[0] = (byte) (wide >> 24);
      buffer[1] = (byte) (wide >> 16);
      buffer[2] = (byte) (wide >> 8);
      buffer[3] = (byte) wide;
      apdu.setOutgoingAndSend((short) 0, (short) 4);
      return;
    } else if (buffer[1] == 0x14) {
      Probe probe = (Probe) shareable;
      try {
        probe.throwSecurityException();
        result = (short) 0x6A06;
      } catch (SecurityException expected) {
        result = (short) 0x6A07;
      }
    } else if (buffer[1] == 0x17) {
      try {
        ((Object) shareable).equals(shareable);
        result = (short) 0x6A08;
      } catch (SecurityException expected) {
        result = (short) 0x6A09;
      }
    } else if (buffer[1] == 0x18 || buffer[1] == 0x19) {
      try {
        ((Object) shareable).equals(shareable);
        result = (short) 0x6A0C;
      } catch (SecurityException staleProxy) {
        result = (short) 0x6A0B;
      }
    } else {
      AID callerAID = JCSystem.getAID();
      Probe probe = (Probe) shareable;
      if (buffer[1] == 0x12) {
        try {
          probe.exercise((byte) 0xA5, (short) 0x1234, (short) 0x2345,
                         callerAID, new byte[] { 0x01 });
          result = (short) 0x6A05;
        } catch (SecurityException expected) {
          result = (short) 0x6A03;
        }
      } else {
        result = probe.exercise((byte) 0xA5, (short) 0x1234,
                                (short) 0x2345, callerAID, null);
      }
    }
    buffer[0] = (byte) (result >> 8);
    buffer[1] = (byte) result;
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }
}
