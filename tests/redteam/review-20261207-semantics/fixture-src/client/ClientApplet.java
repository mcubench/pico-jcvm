package sio.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import sio.contract.Probe;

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
  private byte debugStage;

  private ClientApplet() {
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
