package sio.client;

import javacard.framework.AID;
import javacard.framework.CardRuntimeException;
import javacard.framework.APDU;
import javacard.framework.ISOException;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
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
import sio.contract.Echo;
import sio.contract.Holder;
import sio.contract.LibPeek;
import sio.contract.LibPeekImpl;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ClientApplet extends Applet {
  private static final byte[] CLIENT_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x01
  };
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
  private OwnerPIN coldGcPin;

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

  // F-01 helpers: the converter rejects a branch while operands are pending.
  private static short intIsExpected(int value) {
    return value == 0x22345678 ? (short) 1 : (short) 2;
  }

  private static short refKind(Shareable value) {
    return value == null ? (short) 1 : (short) 2;
  }

  private static final byte[] SIBLING_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x02
  };

  // Returns a stage code when the call throws, so a fault can be located.
  private static short callSibling(byte upTo) {
    short stage = (short) 0x6F60;
    try {
      AID sibling = JCSystem.lookupAID(SIBLING_AID, (short) 0, (byte) SIBLING_AID.length);
      if (sibling == null) return (short) 0x6F61;
      if (upTo == 0) return (short) 0x6F70;
      stage = (short) 0x6F62;
      Shareable peer = JCSystem.getAppletShareableInterfaceObject(sibling, (byte) 0x5D);
      if (peer == null) return (short) 0x6F63;
      if (upTo == 1) return (short) 0x6F71;
      stage = (short) 0x6F64;
      Echo echo = (Echo) peer;
      stage = (short) 0x6F66;
      return echo.bounce((short) 0x7E);
    } catch (CardRuntimeException e) {
      return stage;
    } catch (RuntimeException e) {
      return (short) (stage + 0x10);
    }
  }

  public Shareable getShareableInterfaceObject(AID serverAID, byte parameter) {
    if (serverAID == null) return null;
    // 0x5C: the service calling back. 0x5D: the same-package sibling.
    if (parameter == 0x5C &&
        serverAID.equals(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length)) {
      return new ClientEcho();
    }
    // 0x5E: C12-09 lookup route, a library-implemented Shareable whose field
    // holds the client's array.
    if (parameter == 0x5E &&
        serverAID.equals(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length)) {
      LibPeekImpl impl = new LibPeekImpl();
      impl.mine = c1209Mine;
      return impl;
    }
    if (parameter == 0x5D &&
        serverAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      return new ClientEcho();
    }
    return null;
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
    if (ins == 0x7C || ins == 0x7D) {
      // B9: abort (0x7C) nulls the server's transient entry; commit (0x7D)
      // leaves it.
      probe.keepTransient(null); // allocate the array outside the transaction
      JCSystem.beginTransaction();
      probe.keepTransient(new byte[] {1});
      if (ins == 0x7C) JCSystem.abortTransaction();
      else JCSystem.commitTransaction();
      boolean isNull = probe.transientKeepIsNull();
      if (ins == 0x7C) return isNull ? (short) 0x8001 : (short) 0x8000;
      return isNull ? (short) 0x8101 : (short) 0x8100;
    }
    if (ins == 0x7E) {
      Object[] global = (Object[]) JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
      JCSystem.beginTransaction();
      probe.keepInGlobal(global, new byte[] {1});
      JCSystem.abortTransaction();
      return global[0] == null ? (short) 0x8201 : (short) 0x8200;
    }
    if (ins == 0x7B) {
      Object[] global = (Object[]) JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
      Registry.putAt(global, new byte[] {0x5C});
      short result = probe.readGlobalRegistryEntry(global);
      global[0] = null;
      return result;
    }
    if (ins == 0x78) {
      // A1: leave the client's array in the library static across a reset.
      Registry.put(new byte[] {0x5C});
      return (short) 0x7D00;
    }
    if (ins == 0x79) return probe.readRegistryArray();
    if (ins == 0x7A) {
      Registry.put(null);
      return (short) 0x7E00;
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
    short codes = 0x7500;
    for (byte which = 0; which < 4; which++) {
      codes |= (short) (exceptionCode(probe, which) << (2 * (3 - which)));
    }
    return codes;
  }

  /** C12-09: client to service to client; see the 807F08 review cases. */
  private byte[] c1209Mine;

  private short c1209Reentry(Probe probe, byte mode) {
    // C12-09: client to service to client. The service calls the client's
    // library-implemented Shareable with the client's own array; the
    // library frame sees it as the same array as its client-owned field.
    byte[] mine = new byte[] {0x63};
    // P2 0/1: Shareable field, instanceof and checkcast in the service.
    // P2 2/3: LibPeek field, invokeinterface only. Odd P2: null argument.
    // P2 4/5: lookup route below.
    byte[] argument = (mode & 1) == 1 ? null : mine;
    if (mode >= 4) {
      // P2 4/5: the service acquires the LibPeek by lookup (parameter 0x5E).
      c1209Mine = mine;
      short seen;
      try {
        seen = probe.reenterLibrarySameLookup(argument);
      } catch (SecurityException refused) {
        seen = (short) 0xEE;
      } catch (RuntimeException other) {
        seen = (short) 0xEF;
      }
      c1209Mine = null;
      return (short) (0x8D00 | (seen & 0xFF));
    }
    // Only the retained and typed routes use this object (2026-12-19 review).
    LibPeekImpl impl = new LibPeekImpl();
    impl.mine = mine;
    boolean typed = mode >= 2;
    if (typed) {
      probe.keepClientLibPeek(impl);
    } else {
      probe.keepClientShareable(impl);
    }
    short same;
    try {
      same = typed ? probe.reenterLibrarySameTyped(argument)
                   : probe.reenterLibrarySame(argument);
    } catch (SecurityException refused) {
      same = (short) 0xEE;  // refused before or at the call back
    } catch (RuntimeException other) {
      same = (short) 0xEF;
    }
    if (typed) {
      probe.keepClientLibPeek(null);
    } else {
      probe.keepClientShareable(null);
    }
    return (short) (0x8D00 | (same & 0xFF));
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
    if (buffer[1] == 0x7F) {
      // RTK3-G01 A-3 (P1=0): the service returns a client-owned Shareable it
      // retained; acquisition must refuse it (8501) and the ordinary
      // acquisition must still work afterwards (bit 1). A-1 (P1=1): an SIO
      // call made from a library frame must behave like the direct call
      // (86 03: bit 0 direct, bit 1 through Registry.echoSame).
      AID serviceAID = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                          (byte) SERVICE_AID.length);
      Probe probe = (Probe) JCSystem.getAppletShareableInterfaceObject(
          serviceAID, (byte) 0x5A);
      short result;
      if (buffer[2] == 8) {
        result = c1209Reentry(probe, buffer[3]);
      } else if (buffer[2] == 7) {
        // Candidate 2, cross-applet direction: the holder and the array stored
        // in its field by library code stay behind the firewall for the service.
        Holder holder = new Holder();
        holder.f = new byte[] {0x61};
        Registry.setHolder(holder, new byte[] {0x62});
        Registry.put(holder);
        short seen = probe.readRegistryHolderField();
        Registry.put(null);
        result = (short) (0x8C00 | (seen == (short) 0x7201 ? 1 : 0));
      } else if (buffer[2] == 6) {
        // Candidate 1: a library frame compares a client-owned field to the
        // same array passed as an argument; equal in the client frame (bit 1).
        Holder holder = new Holder();
        byte[] stored = new byte[] {0x60};
        holder.f = stored;
        boolean viaLibrary;
        try {
          viaLibrary = Registry.sameField(holder, stored);
        } catch (RuntimeException failed) {
          viaLibrary = false;
        }
        result = (short) (0x8B00 | (viaLibrary ? 1 : 0) | (holder.f == stored ? 2 : 0));
      } else if (buffer[2] == 5) {
        // Candidate 2: a library-frame store into a client-owned instance
        // field must leave the client's own array readable by the client
        // (bit 0) and by a later direct store (bit 1).
        Holder holder = new Holder();
        byte[] stored = new byte[] {0x5E};
        boolean viaLibrary = false, direct = false;
        try {
          Registry.setHolder(holder, stored);
          viaLibrary = holder.f[0] == 0x5E;
        } catch (RuntimeException failed) {
          viaLibrary = false;
        }
        try {
          holder.f = new byte[] {0x5F};
          direct = holder.f[0] == 0x5F;
        } catch (RuntimeException failed) {
          direct = false;
        }
        result = (short) (0x8A00 | (viaLibrary ? 1 : 0) | (direct ? 2 : 0));
      } else if (buffer[2] == 4) {
        // A-3 control: a server-created, field-held Shareable is still acquired,
        // and a second acquisition succeeds too (8903).
        Shareable first = JCSystem.getAppletShareableInterfaceObject(
            serviceAID, (byte) 0x5D);
        Shareable second = JCSystem.getAppletShareableInterfaceObject(
            serviceAID, (byte) 0x5D);
        result = (short) (0x8900 | (first != null ? 1 : 0) | (second != null ? 2 : 0));
      } else if (buffer[2] >= 2) {
        // A-1/A-2/A-4: the SIO target runs in a library frame of the service
        // context. Reading (2) or storing (3) a client array there, directly
        // (bit 0) or from a library-frame caller (bit 1), must be refused.
        LibPeek lib = (LibPeek) JCSystem.getAppletShareableInterfaceObject(
            serviceAID, (byte) 0x5C);
        byte[] value = new byte[] {0x5C};
        boolean directDenied = false, libraryDenied = false;
        try {
          if (buffer[2] == 2) lib.peek(value); else lib.stash(value);
        } catch (SecurityException expected) {
          directDenied = true;
        }
        try {
          if (buffer[2] == 2) Registry.peek(lib, value); else Registry.stash(lib, value);
        } catch (SecurityException expected) {
          libraryDenied = true;
        }
        Registry.put(null);
        result = (short) ((buffer[2] == 2 ? 0x8700 : 0x8800) |
                          (directDenied ? 1 : 0) | (libraryDenied ? 2 : 0));
      } else if (buffer[2] == 0) {
        probe.keepClientShareable(new ClientEcho());
        boolean refused;
        try {
          refused = JCSystem.getAppletShareableInterfaceObject(
              serviceAID, (byte) 0x5B) == null;
        } catch (SecurityException expected) {
          refused = true;
        }
        Probe again = (Probe) JCSystem.getAppletShareableInterfaceObject(
            serviceAID, (byte) 0x5A);
        // A-3 victim state: the refused acquisition must not clear or replace
        // what the service retained.
        boolean kept = probe.clientShareableStillKept();
        probe.keepClientShareable(null);
        result = (short) (0x8500 | (refused ? 1 : 0) |
                          (again != null && again.sameReference(null) ? 2 : 0) |
                          (kept ? 4 : 0));
      } else {
        byte[] value = new byte[] {1};
        boolean direct = probe.echoArray(value) == value;
        boolean viaLibrary;
        try {
          viaLibrary = Registry.echoSame(probe, value);
        } catch (RuntimeException failed) {
          viaLibrary = false;
        }
        result = (short) (0x8600 | (direct ? 1 : 0) | (viaLibrary ? 2 : 0));
      }
      buffer[0] = (byte) (result >> 8);
      buffer[1] = (byte) result;
      apdu.setOutgoingAndSend((short) 0, (short) 2);
      return;
    }
    if (buffer[1] >= 0x70 && buffer[1] <= 0x7E) {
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
    } else if (buffer[1] == 0x6B) {
      byte[] pin = {0x42};
      coldGcPin = new OwnerPIN((byte) 3, (byte) 1);
      coldGcPin.update(pin, (short) 0, (byte) 1);
      Object[] transfer = (Object[]) JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
      transfer[0] = this;
      transfer[1] = coldGcPin;
      result = ((Probe) shareable).retainForeignReference(transfer);
      transfer[0] = null;
      transfer[1] = null;
    } else if (buffer[1] == 0x6C) {
      byte[] pin = {0x42};
      result = coldGcPin != null && !coldGcPin.isValidated() &&
          coldGcPin.check(pin, (short) 0, (byte) 1) ? (short) 0x6A6C : (short) 0x6F00;
      coldGcPin = null;
    } else if (buffer[1] == 0x6D) {
      JCSystem.requestObjectDeletion();
      result = (short) 0x6A6D;
    } else if (buffer[1] == 0x6F) {
      // Distinct failure codes tell a missing root (6F0A), an unvalidated
      // restored PIN (6F0B), and a null service array (6F0C) apart.
      try {
        OwnerPIN pin = (OwnerPIN) ((Probe) shareable).getRetainedForeignArray();
        if (pin == null) {
          result = (short) 0x6F0A;
        } else if (pin.isValidated()) {
          result = (short) 0x6A6F;
        } else {
          result = (short) 0x6F0B;
        }
      } catch (ClassCastException wrongType) {
        result = (short) 0x6F01;
      } catch (SecurityException denied) {
        result = (short) 0x6F02;
      } catch (NullPointerException missingArray) {
        result = (short) 0x6F0C;
      }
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
    } else if (buffer[1] == 0x59) {
      result = ((Probe) shareable).externalAccessCrypto(buffer[2]);
    } else if (buffer[1] == 0x5A) {
      boolean external = buffer[2] != 0;
      Object[] transfer = (Object[]) JCSystem.makeGlobalArray(
          JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
      if (buffer[2] == 17) {
        ((Probe) shareable).makeExternalAccessEngine(transfer, (byte) 5, true);
        try {
          Signature verifier = (Signature) transfer[0];
          byte[] zeros = new byte[16];
          boolean valid = verifier.verify(zeros, (short) 0, (short) 16,
                                          zeros, (short) 0, (short) 16);
          SensitiveResult.assertFalse();
          result = valid ? (short) 0x6F0F : (short) 0x6B81;
        } finally {
          transfer[0] = null;
        }
      } else if (buffer[2] >= 7) {
        // 7+2k private and 8+2k externalAccess for engine kind k (see the
        // service): 0 Checksum, 1 Cipher, 2 Signature, 3 KeyAgreement,
        // 4 InitializedMessageDigest. Pass 0x6B77+2k, deny 0x6B78+2k.
        byte kind = (byte) ((buffer[2] - 7) / 2);
        boolean open = (buffer[2] & 1) == 0;
        ((Probe) shareable).makeExternalAccessEngine(transfer, kind, open);
        try {
          byte algorithm;
          byte expected;
          if (kind == 0) {
            algorithm = ((Checksum) transfer[0]).getAlgorithm();
            expected = Checksum.ALG_ISO3309_CRC16;
          } else if (kind == 1) {
            algorithm = ((Cipher) transfer[0]).getAlgorithm();
            expected = Cipher.ALG_AES_BLOCK_128_ECB_NOPAD;
          } else if (kind == 2) {
            algorithm = ((Signature) transfer[0]).getAlgorithm();
            expected = Signature.ALG_ECDSA_SHA_256;
          } else if (kind == 3) {
            algorithm = ((KeyAgreement) transfer[0]).getAlgorithm();
            expected = KeyAgreement.ALG_EC_SVDP_DH_PLAIN;
          } else {
            algorithm = ((MessageDigest) transfer[0]).getAlgorithm();
            expected = MessageDigest.ALG_SHA_256;
          }
          result = open && algorithm == expected ? (short) (0x6B77 + 2 * kind)
                                                 : (short) 0x6F0D;
        } catch (SecurityException denied) {
          result = open ? (short) 0x6F0E : (short) (0x6B78 + 2 * kind);
        } finally {
          transfer[0] = null;
        }
      } else if (buffer[2] == 4 || buffer[2] == 5) {
        ((Probe) shareable).makeExternalAccessSignature(transfer);
        try {
          Signature signature = (Signature) transfer[0];
          if (buffer[2] == 4) {
            Key key = KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,
                                          KeyBuilder.LENGTH_EC_FP_256, false);
            try {
              signature.init(key, Signature.MODE_SIGN);
              result = (short) 0x6F06;
            } catch (SecurityException expected) {
              result = (short) 0x6B74;
            }
          } else {
            byte[] input = {0x12, 0x34};
            byte[] output = new byte[80];
            try {
              signature.sign(input, (short) 0, (short) input.length,
                             output, (short) 0);
              result = (short) 0x6F07;
            } catch (CryptoException expected) {
              result = expected.getReason() == CryptoException.INVALID_INIT
                           ? (short) 0x6B75 : (short) 0x6F08;
            }
          }
        } finally {
          transfer[0] = null;
        }
      } else {
        if (buffer[2] == 2) {
          ((Probe) shareable).getExternalAccessDigest(transfer);
        } else {
          ((Probe) shareable).makeExternalAccessDigest(transfer, external);
        }
        try {
          MessageDigest digest = (MessageDigest) transfer[0];
          if (buffer[2] == 2) {
            result = digest.getAlgorithm() == MessageDigest.ALG_SHA_256
                         ? (short) 0x6B72 : (short) 0x6F05;
          } else if (buffer[2] == 6) {
            result = digest.equals(digest) && !digest.equals(this)
                         ? (short) 0x6B76 : (short) 0x6F09;
          } else {
            byte[] input = buffer[2] == 3
                ? JCSystem.makeTransientByteArray((short) 2,
                                                  JCSystem.CLEAR_ON_DESELECT)
                : new byte[] {0x12, 0x34};
            input[0] = 0x12;
            input[1] = 0x34;
            byte[] output = buffer[2] == 3
                ? JCSystem.makeTransientByteArray((short) 32,
                                                  JCSystem.CLEAR_ON_DESELECT)
                : new byte[32];
            short length = digest.doFinal(input, (short) 0,
                                          (short) input.length, output, (short) 0);
            SensitiveResult.assertEquals(length);
            result = external && length == 32 && output[0] == 0x3A &&
                             output[31] == 0x2F
                         ? (short) (buffer[2] == 3 ? 0x6B73 : 0x6B70)
                         : (short) 0x6F03;
          }
        } catch (SecurityException expected) {
          result = external ? (short) 0x6F04 : (short) 0x6B71;
        } finally {
          transfer[0] = null;
        }
      }
    } else if (buffer[1] == 0x60) {
      // Report which applet instance the VM believes is running.
      JCSystem.getAID().getBytes(buffer, (short) 0);
      result = (short) (0x6C00 | (buffer[8] & 0x0F));
    } else if (buffer[1] == 0x5F) {
      // Call the sibling applet of this package through its Shareable object.
      result = callSibling(buffer[3]);
    } else if (buffer[1] == 0x61) {
      // F-01 exceptional variant: the callback throws in the client context and
      // the service catches it; 0x7F00 must still be pending here afterwards.
      result = (short) (0x7F00 - ((Echo) shareable).bounceCaught((short) 1));
    } else if (buffer[1] == 0x5B) {
      // F-01 int variant: 0x7F00 stays pending on this frame during the callback.
      result = (short) (0x7F00 - intIsExpected(0x10000000 + ((Echo) shareable).bounceInt((short) 1)));
    } else if (buffer[1] == 0x5C) {
      // F-01 reference variant: 0x7F00 stays pending below a returned reference.
      result = (short) (0x7F00 - refKind(((Echo) shareable).bounceRef((short) 1)));
    } else if (buffer[1] == 0x5D) {
      // F-01: 0x7F00 stays pending on this frame while the service calls back
      // into this context. A nested return that leaks an operand onto this
      // frame changes the subtraction or faults it.
      result = (short) (0x7F00 - ((Echo) shareable).bounce((short) 1));
    } else if (buffer[1] == 0x5E) {
      short mark = 0x7A7A;
      try {
        result = ((Echo) shareable).bounce((short) buffer[3]);
      } catch (CryptoException leaf) {
        if (leaf.getReason() == (short) 0x4321 && mark == (short) 0x7A7A) {
          result = (short) 0x6C01;
        } else {
          result = (short) 0x6F10;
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
