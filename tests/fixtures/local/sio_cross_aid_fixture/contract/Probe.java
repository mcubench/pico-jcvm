package sio.contract;

import javacard.framework.Shareable;
import javacard.framework.AID;

public interface Probe extends Shareable {
  short exercise(byte marker, short offset, short wide, AID callerAID,
                 byte[] nullable);
  short isAppletActiveDuringSio();
  /** C12-09: calls the client's library-implemented LibPeek back with value. */
  short reenterLibrarySame(byte[] value);
  short probeTransientAllocationDuringSio();
  short sensitiveCopy();
  short sensitiveFailedCopy();
  short sensitiveAIDResults();
  short sensitiveAtomicUtilResults();
  short noSensitiveApi();
  short sensitiveDigestResult();
  short externalAccessCrypto(byte phase);
  void makeExternalAccessDigest(Object[] transfer, boolean externalAccess);
  void getExternalAccessDigest(Object[] transfer);
  void makeExternalAccessSignature(Object[] transfer);
  void makeExternalAccessEngine(Object[] transfer, byte kind, boolean externalAccess);
  short sensitiveDigestFailure();
  short sensitiveCipherResult();
  short sensitiveSignatureResult();
  short sensitiveSignatureMismatchResult();
  short sensitiveObjectResult();
  byte[] sensitiveGlobalArrayResult();
  short sensitiveKeyBuilderResult();
  short sensitiveFailedKeyBuilderResult();
  short sensitivePinResults();
  short sensitivePinVirtualResults();
  short sensitiveOwnerPinXResults();
  short sensitiveRandomDataResults();
  short sensitiveArrayCapabilityResults();
  int exerciseWide(int value);
  Object dupXForeignReferenceProbe(Object foreignReference);
  short throwSecurityException();
  short rejectForeignException(RuntimeException exception);
  short throwCryptoException();
  short throwArrayIndexOutOfBoundsException();
  short inspectInheritedInterfaces();
  short validateNonAtomicUtil();
  short inspectPrivateArray(byte[] value);
  short inspectPrivateArrayNative(byte[] value);
  short inspectGlobalReference(Object[] values);
  short retainForeignReference(Object[] values);
  Object getRetainedForeignArray();
  boolean retainedForeignArrayIsNull();
  void clearRetainedForeignArray();
  boolean retainedForeignArrayIsEmpty();
  byte[] echoArray(byte[] value);
  boolean sameReference(byte[] reference);
  boolean sameReferences(byte[] left, byte[] right);
  short inspectForeignCast(Object value);
  short inspectForeignInstanceof(Object value);
  short retainShareableReference(Shareable value);
  // RTK3-G01 A-3: the service keeps a client Shareable and offers it back.
  void keepClientShareable(Shareable value);
  boolean clientShareableStillKept();
  short rejectIncompatibleShareableReference(Object value);
  short clearRetainedForeignReferences();
  short inspectForeignOneShot(Object value);
  // Review findings (docs/review_claude_20261127.md).
  short readRegistryArray();
  // Candidate 2: read the array a client stored in its own Holder via the library.
  short readRegistryHolderField();
  boolean registryIsEmpty();
  // A1 (SEC_INV_001/002): handle collision, and the write direction.
  short collideRegistryArray();
  void putRegistryArray();
  // B9 (RTK-02): the server keeps a client object in a transient Object[] or
  // in a global Object[] the client passed; the client aborts its transaction.
  void keepTransient(Object value);
  boolean transientKeepIsNull();
  void keepInGlobal(Object[] global, Object value);
  // A1: global Object[] entry written through library code by the client.
  short readGlobalRegistryEntry(Object[] global);
  short touchDeselectTransient();
  short throwIso(short reason);
  short raiseVmArrayIndex();
  short raiseNativeCrypto();
  // Inventory G28: the server keeps an object it creates inside the
  // caller's transaction in its own CLEAR_ON_RESET Object[].
  void storeCreatedObject();
  boolean createdObjectIsNull();
  // FW-28/SHR-07 (finding B): a caller's JCRE-owned exception passed in must
  // not be storable by the service.
  short retainJcreException(RuntimeException exception);
  // FW-25: the Util native shortcuts also refuse this service's
  // CLEAR_ON_DESELECT array while another applet is selected.
  short touchDeselectTransientNative();
  // FW-25: RSA and EC TRANSIENT_DESELECT keys and the RSA Signature, ECDSA and
  // ECDH engines refuse them while another applet is selected.
  short useDeselectKeysNative();
  // C12-09 typed route (2026-12-18): the service keeps the client's
  // library-implemented LibPeek in a LibPeek field and calls it back with no
  // instanceof or checkcast, which refuse a foreign object before the call.
  void keepClientLibPeek(LibPeek value);
  short reenterLibrarySameTyped(byte[] value);
  // C12-09 lookup route: the service acquires the client's library-implemented
  // LibPeek through getAppletShareableInterfaceObject (parameter 0x5E) and
  // calls it back with value while the client is on the call stack.
  short reenterLibrarySameLookup(byte[] value);
}
