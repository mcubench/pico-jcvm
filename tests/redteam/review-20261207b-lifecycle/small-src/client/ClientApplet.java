package sio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ClientApplet extends Applet {
  private static final byte[] SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  private RuntimeException retainedException;
  private static RuntimeException retainedStaticException;
  private Object retainedAbortedPersistent;
  private Object retainedAbortedPersistentAlias;
  private Object retainedAbortedTransient;
  private Object retainedAbortedTransientAlias;
  private Object retainedGraph;
  private static Object retainedGraphStatic;
  private Object retainedGraphAlias;
  private Object[] retainedGraphHolder;
  private byte debugStage;

  private ClientApplet() {
    retainedGraphHolder = new Object[1];
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ClientApplet();
  }

  private Probe getProbe() {
    AID server = JCSystem.lookupAID(SERVICE_AID, (short) 0,
                                    (byte) SERVICE_AID.length);
    return (Probe) JCSystem.getAppletShareableInterfaceObject(server, (byte) 0x5A);
  }

  // 0 null; 1 exact expected byte[] length/payload; 2 wrong data/type;
  // 3 SecurityException; 4 another RuntimeException.
  private byte arrayState(Object value, boolean transientExpected) {
    if (value == null) return 0;
    try {
      byte[] array = (byte[]) value;
      if (transientExpected) {
        return array.length == 2 && array[0] == (byte) 0x5A &&
               array[1] == (byte) 0x6B ? (byte) 1 : (byte) 2;
      }
      return array.length == 1 && array[0] == (byte) 0x5A ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private byte arrayLength(Object value) {
    try {
      return (byte) ((byte[]) value).length;
    } catch (RuntimeException failure) {
      return (byte) 0xFF;
    }
  }

  private byte arrayByte(Object value, short index) {
    try {
      byte[] array = (byte[]) value;
      return index < (short) array.length ? array[index] : (byte) 0x7E;
    } catch (RuntimeException failure) {
      return (byte) 0x7F;
    }
  }

  // 0 null; 1 concrete fresh AIOOBE and Object.equals are usable; 2-4 failures.
  private byte useException(Object value) {
    if (value ==  null) return 0;
    try {
      ArrayIndexOutOfBoundsException copy = (ArrayIndexOutOfBoundsException) value;
      return copy.equals(copy) ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private void putShort(byte[] buffer, short offset, short value) {
    buffer[offset] = (byte) value;
    buffer[(short) (offset + 1)] = (byte) (value >> 8);
  }

  private void rtk02(APDU apdu, Probe probe, boolean commit) {
    debugStage = 0x10;
    retainedAbortedPersistent = null;
    retainedAbortedPersistentAlias = null;
    retainedAbortedTransient = null;
    retainedAbortedTransientAlias = null;
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
    Object[] alias = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
    JCSystem.beginTransaction();
    byte[] persistent = new byte[1];
    persistent[0] = (byte) 0x5A;
    byte[] transientValue = JCSystem.makeTransientByteArray(
        (short) 2, JCSystem.CLEAR_ON_RESET);
    transientValue[0] = (byte) 0x5A;
    transientValue[1] = (byte) 0x6B;
    global[0] = persistent;
    global[1] = transientValue;
    Object echoedPersistent = probe.echoTransactionObject(persistent);
    Object echoedTransient = probe.echoTransactionObject(transientValue);
    short serviceSetup = probe.retainTransactionObjects(
        persistent, transientValue, global);
    alias[0] = persistent;
    alias[1] = transientValue;
    byte clientSetup = 0;
    if (persistent != null) clientSetup |= 1;
    if (transientValue != null) clientSetup |= 2;
    if (global != null) clientSetup |= 4;
    if (alias != null) clientSetup |= 8;
    if (global[0] == persistent) clientSetup |= 16;
    if (global[1] == transientValue) clientSetup |= 32;
    if (alias[0] == persistent) clientSetup |= 64;
    if (alias[1] == transientValue) clientSetup |= (byte) 0x80;
    byte returnSetup = (byte) ((echoedPersistent == persistent ? 1 : 0) |
                               (echoedTransient == transientValue ? 2 : 0));
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();
    debugStage = 0x20;

    byte locals = (byte) ((persistent != null ? 1 : 0) |
                          (transientValue != null ? 2 : 0) |
                          (echoedPersistent != null ? 4 : 0) |
                          (echoedTransient != null ? 8 : 0));
    byte globalState = (byte) ((global != null ? 1 : 0) |
        (global != null && global[0] != null ? 2 : 0) |
        (global != null && global[1] != null ? 4 : 0) |
        (alias != null ? 8 : 0) |
        (alias != null && alias[0] != null ? 16 : 0) |
        (alias != null && alias[1] != null ? 32 : 0));
    byte persistentLocal = arrayState(persistent, false);
    byte transientLocal = arrayState(transientValue, true);
    byte echoedPersistentState = arrayState(echoedPersistent, false);
    byte echoedTransientState = arrayState(echoedTransient, true);
    byte globalPersistent = global == null ? 0 : arrayState(global[0], false);
    byte globalTransient = global == null ? 0 : arrayState(global[1], true);
    byte aliasPersistent = alias == null ? 0 : arrayState(alias[0], false);
    byte aliasTransient = alias == null ? 0 : arrayState(alias[1], true);
    byte foreign0 = arrayState(probe.getRetainedTransactionObject((byte) 0), false);
    debugStage = 0x22;
    byte foreign1 = arrayState(probe.getRetainedTransactionObject((byte) 1), true);
    byte foreign2 = arrayState(probe.getRetainedTransactionObject((byte) 2), false);
    byte foreign3 = arrayState(probe.getRetainedTransactionObject((byte) 3), true);
    debugStage = 0x23;
    Object returnedGlobalPersistent = global == null ? null :
        probe.getGlobalTransactionObject(global, (byte) 0);
    Object returnedGlobalTransient = global == null ? null :
        probe.getGlobalTransactionObject(global, (byte) 1);
    byte returnedGlobalPersistentState = arrayState(returnedGlobalPersistent, false);
    byte returnedGlobalTransientState = arrayState(returnedGlobalTransient, true);
    short foreignAccess = global == null ? 1 : probe.inspectGlobalValues(global);
    debugStage = 0x24;

    // Preserve any surviving objects through the APDU boundary, where the PC
    // runtime performs requested GC, and retain independent identity aliases.
    retainedAbortedPersistent = global[0];
    retainedAbortedPersistentAlias = retainedAbortedPersistent;
    retainedAbortedTransient = global[1];
    retainedAbortedTransientAlias = retainedAbortedTransient;
    byte identity = (byte) ((returnedGlobalPersistent == global[0] ? 1 : 0) |
        (returnedGlobalTransient == global[1] ? 2 : 0) |
        (alias[0] == global[0] ? 4 : 0) |
        (alias[1] == global[1] ? 8 : 0) |
        (retainedAbortedPersistent == global[0] ? 16 : 0) |
        (retainedAbortedTransient == global[1] ? 32 : 0));
    JCSystem.requestObjectDeletion();
    debugStage = 0x25;

    byte[] buffer = apdu.getBuffer();
    putShort(buffer, (short) 0, serviceSetup);
    buffer[2] = clientSetup;
    buffer[3] = returnSetup;
    putShort(buffer, (short) 4, probe.inspectRetainedTransactionObjects());
    buffer[6] = locals;
    buffer[7] = globalState;
    buffer[8] = persistentLocal;
    buffer[9] = transientLocal;
    buffer[10] = echoedPersistentState;
    buffer[11] = echoedTransientState;
    buffer[12] = globalPersistent;
    buffer[13] = globalTransient;
    buffer[14] = aliasPersistent;
    buffer[15] = aliasTransient;
    buffer[16] = (byte) ((foreign0 & 7) | ((foreign1 & 7) << 3));
    buffer[17] = (byte) ((foreign2 & 7) | ((foreign3 & 7) << 3));
    buffer[18] = returnedGlobalPersistentState;
    buffer[19] = returnedGlobalTransientState;
    buffer[20] = identity;
    buffer[21] = JCSystem.isObjectDeletionSupported() ? (byte) 1 : (byte) 0;
    buffer[22] = globalPersistent;
    buffer[23] = globalTransient;
    putShort(buffer, (short) 24, foreignAccess);
    buffer[26] = arrayLength(global[0]);
    buffer[27] = arrayByte(global[0], (short) 0);
    buffer[28] = arrayLength(global[1]);
    buffer[29] = arrayByte(global[1], (short) 0);
    buffer[30] = arrayByte(global[1], (short) 1);
    apdu.setOutgoingAndSend((short) 0, (short) 31);
  }

  private void rtk02GcReuse(APDU apdu) {
    debugStage = 0x30;
    byte beforePersistent = arrayState(retainedAbortedPersistent, false);
    byte beforeTransient = arrayState(retainedAbortedTransient, true);
    byte identity = (byte) ((retainedAbortedPersistentAlias == retainedAbortedPersistent ? 1 : 0) |
                            (retainedAbortedTransientAlias == retainedAbortedTransient ? 2 : 0));
    Object[] replacements = new Object[16];
    boolean allAllocated = true;
    boolean allDistinct = true;
    for (short index = 0; index < (short) replacements.length; index++) {
      byte[] replacement = new byte[3];
      replacement[0] = (byte) index;
      replacement[1] = (byte) (index + 1);
      replacement[2] = (byte) 0x7E;
      replacements[index] = replacement;
      if (replacements[index] == null) allAllocated = false;
      if (retainedAbortedPersistent == replacements[index] ||
          retainedAbortedTransient == replacements[index]) {
        allDistinct = false;
      }
    }
    debugStage = 0x31;
    byte[] buffer = apdu.getBuffer();
    buffer[0] = beforePersistent;
    buffer[1] = beforeTransient;
    buffer[2] = identity;
    buffer[3] = (byte) replacements.length;
    buffer[4] = (byte) ((allDistinct ? 1 : 0) | (allAllocated ? 2 : 0));
    buffer[5] = arrayState(retainedAbortedPersistent, false);
    buffer[6] = arrayState(retainedAbortedTransient, true);
    buffer[7] = (byte) ((retainedAbortedPersistentAlias == retainedAbortedPersistent ? 1 : 0) |
                        (retainedAbortedTransientAlias == retainedAbortedTransient ? 2 : 0) |
                        (beforePersistent == buffer[5] ? 4 : 0) |
                        (beforeTransient == buffer[6] ? 8 : 0));
    buffer[8] = arrayLength(retainedAbortedPersistent);
    buffer[9] = arrayByte(retainedAbortedPersistent, (short) 0);
    buffer[10] = arrayLength(retainedAbortedTransient);
    buffer[11] = arrayByte(retainedAbortedTransient, (short) 0);
    buffer[12] = arrayByte(retainedAbortedTransient, (short) 1);
    apdu.setOutgoingAndSend((short) 0, (short) 13);
  }

  private void rtk05(APDU apdu, Probe probe, boolean commit) {
    // Clear the positive control before starting, so abort cannot restore it.
    retainedException = null;
    retainedStaticException = null;
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
    RuntimeException copied = null;
    byte setup = 0;
    JCSystem.beginTransaction();
    try {
      probe.raiseVmArrayIndex();
    } catch (ArrayIndexOutOfBoundsException freshCopy) {
      copied = freshCopy;
      setup |= 1;
    } catch (SecurityException substituted) {
      setup = 0x41;
    } catch (javacard.framework.SystemException substituted) {
      setup = 0x42;
    } catch (IndexOutOfBoundsException wrongParent) {
      setup = 0x43;
    } catch (RuntimeException wrongException) {
      setup = 0x44;
    }
    if (copied != null) setup |= 16;
    try {
      retainedException = copied;
      if (copied != null && retainedException == copied) setup |= 2;
    } catch (SecurityException denied) {
      setup |= 32;
    }
    try {
      retainedStaticException = copied;
      if (copied != null && retainedStaticException == copied) setup |= 4;
    } catch (SecurityException denied) {
      setup |= 64;
    }
    try {
      global[0] = copied;
      if (copied != null && global[0] == copied) setup |= 8;
    } catch (SecurityException denied) {
      setup |= (byte) 0x80;
    }
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();

    byte roots = (byte) ((copied != null ? 1 : 0) |
                         (retainedException != null ? 2 : 0) |
                         (retainedStaticException != null ? 4 : 0) |
                         (global != null && global[0] != null ? 8 : 0) |
                         (global == null ? 16 : 0));
    byte[] buffer = apdu.getBuffer();
    buffer[0] = setup;
    buffer[1] = roots;
    buffer[2] = useException(copied);
    buffer[3] = useException(retainedException);
    buffer[4] = useException(retainedStaticException);
    buffer[5] = global == null ? 0 : useException(global[0]);
    apdu.setOutgoingAndSend((short) 0, (short) 6);
  }

  private byte cachedExceptionState(Object value) {
    if (value == null) return 0;
    try {
      ISOException copy = (ISOException) value;
      return copy.getReason() == (short) 0x6A88 && copy.equals(copy) ? (byte) 1 : (byte) 2;
    } catch (SecurityException denied) {
      return 3;
    } catch (RuntimeException wrong) {
      return 4;
    }
  }

  private void cachedIso(APDU apdu, Probe probe, boolean commit) {
    debugStage = 0x50;
    retainedException = null;
    retainedStaticException = null;
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 1);
    RuntimeException cached = null;
    byte setup = 0;
    JCSystem.beginTransaction();
    try {
      probe.throwIso((short) 0x6A88);
    } catch (ISOException caught) {
      cached = caught;
      setup = 1;
    } catch (SecurityException substituted) {
      setup = 2;
    } catch (RuntimeException wrong) {
      setup = 3;
    }
    retainedException = cached;
    retainedStaticException = cached;
    global[0] = cached;
    if (cached != null && global[0] == cached) setup |= 4;
    if (retainedException == cached && retainedStaticException == cached) setup |= 8;
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();
    byte[] buffer = apdu.getBuffer();
    buffer[0] = setup;
    buffer[1] = (byte) ((cached != null ? 1 : 0) | (retainedException != null ? 2 : 0) |
                        (retainedStaticException != null ? 4 : 0) | (global[0] != null ? 8 : 0));
    buffer[2] = cachedExceptionState(cached);
    buffer[3] = cachedExceptionState(retainedException);
    buffer[4] = cachedExceptionState(retainedStaticException);
    buffer[5] = cachedExceptionState(global[0]);
    apdu.setOutgoingAndSend((short) 0, (short) 6);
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

  private Object libraryValue() {
    try {
      return Registry.get();
    } catch (SecurityException denied) {
      return null;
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

  private byte foreignGraphState(Probe probe, Object value) {
    if (value == null) return 0;
    try {
      return (byte) probe.inspectGraph((Object[]) value);
    } catch (SecurityException denied) {
      return 3;
    }
  }

  private void graphLifecycle(APDU apdu, Probe probe, boolean commit) {
    debugStage = 0x40;
    retainedGraphStatic = null;
    retainedGraph = null;
    retainedGraphAlias = null;
    retainedGraphHolder[0] = null;
    Registry.put(null);
    Object[] global = (Object[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_OBJECT, (short) 2);
    byte setup = 0;
    JCSystem.beginTransaction();
    Object[] graph = new Object[2];
    byte[] persistent = new byte[] {(byte) 0x5A, (byte) 0x6B};
    byte[] transientLeaf = JCSystem.makeTransientByteArray(
        (short) 1, JCSystem.CLEAR_ON_RESET);
    transientLeaf[0] = (byte) 0x43;
    graph[0] = persistent;
    graph[1] = transientLeaf;
    debugStage = 0x41;
    global[0] = graph;
    debugStage = 0x42;
    global[1] = transientLeaf;
    debugStage = 0x49;
    retainedGraphStatic = graph;
    debugStage = 0x4A;
    retainedGraph = graph;
    retainedGraphAlias = graph;
    debugStage = 0x4B;
    try {
      retainedGraphHolder[0] = graph;
    } catch (SecurityException denied) {
      setup |= 0x20;
    }
    try {
      debugStage = 0x43;
      Registry.put(graph);
      if (libraryValue() == graph) setup |= 1;
    } catch (SecurityException denied) {
      setup |= 2;
    }
    if (graph != null && persistent.length == 2 && transientLeaf.length == 1) setup |= 4;
    if (global[0] == graph && global[1] == transientLeaf) setup |= 8;
    if (retainedGraph == graph && retainedGraphStatic == graph &&
        retainedGraphHolder[0] == graph) setup |= 16;
    debugStage = 0x44;
    if (commit) JCSystem.commitTransaction();
    else JCSystem.abortTransaction();

    debugStage = 0x45;
    byte[] buffer = apdu.getBuffer();
    buffer[0] = setup;
    buffer[11] = JCSystem.isObjectDeletionSupported() ? (byte) 1 : (byte) 0;
    buffer[1] = (byte) ((graph != null ? 1 : 0) |
                        (retainedGraph != null ? 2 : 0) |
                        (retainedGraphStatic != null ? 4 : 0) |
                        (libraryValue() != null ? 8 : 0) |
                        (global[0] != null ? 16 : 0) |
                        (retainedGraphHolder[0] != null ? 32 : 0));
    debugStage = 0x4C;
    buffer[2] = graphState(graph);
    buffer[3] = graphState(retainedGraph);
    debugStage = 0x4D;
    buffer[4] = graphState(retainedGraphStatic);
    debugStage = 0x4E;
    buffer[5] = graphState(libraryValue());
    debugStage = 0x4F;
    buffer[6] = graphState(global[0]);
    buffer[7] = transientLeafState(global[1]);
    buffer[8] = graphState(retainedGraphHolder[0]);
    buffer[9] = (byte) ((retainedGraphAlias == retainedGraph ? 1 : 0) |
                        (retainedGraphStatic == retainedGraph ? 2 : 0) |
                        (libraryValue() == retainedGraph ? 4 : 0));
    debugStage = 0x51;
    buffer[10] = foreignGraphState(probe, retainedGraph);
    debugStage = 0x46;
    JCSystem.requestObjectDeletion();
    apdu.setOutgoingAndSend((short) 0, (short) 12);
  }

  private void graphReuse(APDU apdu, Probe probe) {
    debugStage = 0x47;
    byte[] buffer = apdu.getBuffer();
    buffer[2] = graphState(retainedGraph);
    buffer[3] = graphState(retainedGraphStatic);
    buffer[4] = graphState(libraryValue());
    buffer[5] = graphState(retainedGraphHolder[0]);
    buffer[6] = (byte) ((retainedGraphAlias == retainedGraph ? 1 : 0) |
                        (retainedGraphStatic == retainedGraph ? 2 : 0) |
                        (libraryValue() == retainedGraph ? 4 : 0));
    buffer[7] = foreignGraphState(probe, retainedGraph);
    buffer[8] = cachedExceptionState(retainedException);
    buffer[9] = cachedExceptionState(retainedStaticException);
    Object[] replacements = new Object[16];
    boolean allAllocated = true;
    boolean allDistinct = true;
    for (short index = 0; index < (short) replacements.length; index++) {
      debugStage = (byte) (0x68 + index);
      byte[] replacement = new byte[3];
      replacement[0] = (byte) index;
      replacement[1] = (byte) (index + 1);
      replacement[2] = (byte) 0x7E;
      replacements[index] = replacement;
      if (replacements[index] == null) allAllocated = false;
      if (retainedGraph == replacements[index] || retainedGraphStatic == replacements[index] ||
          libraryValue() == replacements[index]) allDistinct = false;
    }
    debugStage = 0x78;
    buffer[0] = (byte) replacements.length;
    buffer[1] = (byte) ((allAllocated ? 1 : 0) | (allDistinct ? 2 : 0));
    JCSystem.requestObjectDeletion();
    apdu.setOutgoingAndSend((short) 0, (short) 10);
  }

  private void nestedLifecycle(APDU apdu, Probe probe, boolean commit) {
    debugStage = 0x48;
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
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    Probe probe = getProbe();
    try {
    if (buffer[1] == 0x20) {
      rtk02(apdu, probe, buffer[2] == 1);
    } else if (buffer[1] == 0x22) {
      rtk02GcReuse(apdu);
    } else if (buffer[1] == 0x30) {
      rtk05(apdu, probe, buffer[2] == 1);
    } else if (buffer[1] == 0x40) {
      cachedIso(apdu, probe, buffer[2] == 1);
    } else if (buffer[1] == 0x41) {
      nestedLifecycle(apdu, probe, true);
    } else if (buffer[1] == 0x42) {
      nestedLifecycle(apdu, probe, false);
    } else if (buffer[1] == 0x43) {
      graphLifecycle(apdu, probe, buffer[2] == 1);
    } else if (buffer[1] == 0x44) {
      graphReuse(apdu, probe);
    } else {
      ISOException.throwIt((short) 0x6D00);
    }
    } catch (SecurityException failure) {
      ISOException.throwIt((short) (0x6100 | (debugStage & 0xFF)));
    } catch (NullPointerException failure) {
      ISOException.throwIt((short) (0x6200 | (debugStage & 0xFF)));
    } catch (ArrayIndexOutOfBoundsException failure) {
      ISOException.throwIt((short) (0x6300 | (debugStage & 0xFF)));
    } catch (ArrayStoreException failure) {
      ISOException.throwIt((short) (0x6400 | (debugStage & 0xFF)));
    } catch (javacard.framework.SystemException failure) {
      ISOException.throwIt((short) (0x6500 | (debugStage & 0xFF)));
    } catch (RuntimeException failure) {
      ISOException.throwIt((short) (0x6600 | (debugStage & 0xFF)));
    }
  }
}
