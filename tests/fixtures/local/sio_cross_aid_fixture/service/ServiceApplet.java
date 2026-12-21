package sio.service;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.OwnerPINBuilder;
import javacard.framework.OwnerPINx;
import javacard.framework.OwnerPINxWithPredecrement;
import javacard.framework.PIN;
import javacard.framework.SensitiveArrays;
import javacard.framework.Shareable;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacardx.framework.util.ArrayLogic;
import javacard.security.CryptoException;
import javacard.security.Checksum;
import javacard.security.InitializedMessageDigest;
import javacard.security.RandomData;
import javacard.security.MessageDigest;
import javacard.security.AESKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyPair;
import javacard.security.KeyAgreement;
import javacard.security.ECPrivateKey;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.KeyBuilder;
import javacard.security.Signature;
import javacardx.crypto.Cipher;
import javacardx.security.SensitiveResult;
import sio.contract.Echo;
import sio.contract.LibPeek;
import sio.contract.LibPeekImpl;
import sio.contract.Probe;
import sio.contract.Registry;

public final class ServiceApplet extends Applet implements Probe, Echo {
  private static final byte[] CLIENT_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x01
  };
  private static final byte[] CLIENT_SIBLING_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x04, 0x02
  };
  private static final byte[] SERVICE_AID = {
    (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x01
  };
  private static Object retainedForeignStatic;
  private static byte descriptorByte;
  private static short descriptorShort;
  private static int descriptorInt;
  private ForeignReferenceHolder retainedForeignInstance;
  private Object[] retainedForeignArray;
  private static boolean installDeselectTransientAllowed;
  private byte[] deselectTransient;
  private Object[] createdObjectSlot;
  private AESKey deselectKey;
  private RSAPrivateCrtKey deselectRsaKey;
  private ECPrivateKey deselectEcKey;
  private MessageDigest externalDigest;

  private ServiceApplet() {
    createdObjectSlot = JCSystem.makeTransientObjectArray((short) 1,
                                                          JCSystem.CLEAR_ON_RESET);
    try {
      byte[] transientBytes = JCSystem.makeTransientByteArray(
          (short) 1, JCSystem.CLEAR_ON_DESELECT);
      deselectTransient = transientBytes;
      installDeselectTransientAllowed = transientBytes != null &&
          JCSystem.isTransient(transientBytes) == JCSystem.CLEAR_ON_DESELECT;
    } catch (SystemException rejected) {
      installDeselectTransientAllowed = false;
    }
    // FW-25 item 3: a CLEAR_ON_DESELECT key, created while installing.
    deselectKey = (AESKey) KeyBuilder.buildKey(
        KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
    deselectRsaKey = (RSAPrivateCrtKey) KeyBuilder.buildKey(
        KeyBuilder.TYPE_RSA_CRT_PRIVATE_TRANSIENT_DESELECT,
        KeyBuilder.LENGTH_RSA_512, false);
    deselectEcKey = (ECPrivateKey) KeyBuilder.buildKey(
        KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT,
        KeyBuilder.LENGTH_EC_FP_256, false);
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new ServiceApplet();
  }

  public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
    if (parameter == 0x5B && clientAID != null &&
        clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      return keptClientShareable;
    }
    if (parameter == 0x5D && clientAID != null &&
        clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      // RTK3-G01 A-3 control: a Shareable the server created and holds in its
      // own field is a legitimate acquisition result.
      if (ownFieldShareable == null) ownFieldShareable = new LibPeekImpl();
      return ownFieldShareable;
    }
    if (parameter == 0x5C && clientAID != null &&
        clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length)) {
      if (collisionArrays == null) {
        Object[] holder = new Object[48];
        for (short i = 0; i < (short) holder.length; i++) {
          holder[i] = new byte[] {(byte) 0x21};
        }
        collisionArrays = holder;
      }
      return new LibPeekImpl();
    }
    if (parameter != 0x5A || clientAID == null ||
        (!clientAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length) &&
         !clientAID.equals(CLIENT_SIBLING_AID, (short) 0,
                           (byte) CLIENT_SIBLING_AID.length))) {
      return null;
    }
    return this;
  }

  public short exercise(byte marker, short offset, short wide, AID callerAID,
                        byte[] nullable) {
    descriptorByte = marker;
    descriptorShort = offset;
    descriptorInt = 0x12345678;
    if (descriptorByte != (byte) 0xA5 || descriptorShort != (short) 0x1234 ||
        descriptorInt != 0x12345678) {
      return (short) 0x6F02;
    }
    AID caller = JCSystem.getPreviousContextAID();
    AID self = JCSystem.getAID();
    if (marker != (byte) 0xA5 || offset != (short) 0x1234 ||
        wide != (short) 0x2345 || callerAID == null || nullable != null ||
        caller == null || self == null ||
        !callerAID.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length) ||
        !caller.equals(CLIENT_AID, (short) 0, (byte) CLIENT_AID.length) ||
        !self.equals(SERVICE_AID, (short) 0, (byte) SERVICE_AID.length)) {
      return (short) 0x6F01;
    }
    return (short) 0x4567;
  }

  public short isAppletActiveDuringSio() {
    AID caller = JCSystem.getPreviousContextAID();
    AID client = JCSystem.lookupAID(CLIENT_AID, (short) 0,
                                   (byte) CLIENT_AID.length);
    AID sibling = JCSystem.lookupAID(CLIENT_SIBLING_AID, (short) 0,
                                     (byte) CLIENT_SIBLING_AID.length);
    AID service = JCSystem.getAID();
    byte[] unknownBytes = { (byte) 0xA0, 0, 0, 0, 0x7E };
    AID unregistered = new AID(unknownBytes, (short) 0,
                               (byte) unknownBytes.length);
    boolean clientIsCaller = caller != null && caller.equals(
        CLIENT_AID, (short) 0, (byte) CLIENT_AID.length);
    boolean siblingIsCaller = caller != null && caller.equals(
        CLIENT_SIBLING_AID, (short) 0,
        (byte) CLIENT_SIBLING_AID.length);
    boolean activeClientMatchesCaller = client != null && sibling != null &&
        ((clientIsCaller && JCSystem.isAppletActive(client) &&
          !JCSystem.isAppletActive(sibling)) ||
         (siblingIsCaller && JCSystem.isAppletActive(sibling) &&
          !JCSystem.isAppletActive(client)));
    return activeClientMatchesCaller && caller != null &&
                   JCSystem.isAppletActive(caller) && service != null &&
                   !JCSystem.isAppletActive(service) &&
                   !JCSystem.isAppletActive(unregistered)
               ? (short) 0x6A4B
               : (short) 0x6A4C;
  }

  public short probeTransientAllocationDuringSio() {
    if (!installDeselectTransientAllowed) return (short) 0x6A51;
    byte result = 0;
    try {
      JCSystem.makeTransientBooleanArray((short) 1,
                                         JCSystem.CLEAR_ON_DESELECT);
    } catch (SystemException expected) {
      if (expected.getReason() == SystemException.ILLEGAL_TRANSIENT) result |= 1;
    }
    try {
      JCSystem.makeTransientByteArray((short) 1,
                                      JCSystem.CLEAR_ON_DESELECT);
    } catch (SystemException expected) {
      if (expected.getReason() == SystemException.ILLEGAL_TRANSIENT) result |= 2;
    }
    try {
      JCSystem.makeTransientShortArray((short) 1,
                                       JCSystem.CLEAR_ON_DESELECT);
    } catch (SystemException expected) {
      if (expected.getReason() == SystemException.ILLEGAL_TRANSIENT) result |= 4;
    }
    try {
      JCSystem.makeTransientObjectArray((short) 1,
                                        JCSystem.CLEAR_ON_DESELECT);
    } catch (SystemException expected) {
      if (expected.getReason() == SystemException.ILLEGAL_TRANSIENT) result |= 8;
    }
    byte[] resetBytes;
    try {
      resetBytes = JCSystem.makeTransientByteArray(
          (short) 1, JCSystem.CLEAR_ON_RESET);
    } catch (SystemException unexpected) {
      return (short) 0x6A61;
    }
    Object[] resetObjects;
    try {
      resetObjects = JCSystem.makeTransientObjectArray(
          (short) 1, JCSystem.CLEAR_ON_RESET);
    } catch (SystemException unexpected) {
      return (short) 0x6A62;
    }
    if (resetBytes != null && resetObjects != null)
      result |= 32;
    return result == 47 ? (short) 0x6A52 : (short) 0x6A53;
  }

  public int exerciseWide(int value) {
    return value == 0x12345678 ? 0x76543210 : 0x6F010001;
  }

  public Object dupXForeignReferenceProbe(Object foreignReference) {
    return foreignReference;
  }

  private boolean sensitiveResultUnassigned() {
    try {
      SensitiveResult.assertEquals((short) 0x7777);
      return false;
    } catch (SecurityException expected) {
      return true;
    }
  }

  public short validateNonAtomicUtil() {
    byte[] source = { 1, 2 };
    byte[] destination = { 3, 4 };
    try {
      Util.arrayCopyNonAtomic(source, (short) 0, destination, (short) 0,
                              (short) -1);
      return (short) 0x6A71;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (destination[0] != 3 || destination[1] != 4 ||
          !sensitiveResultUnassigned()) return (short) 0x6A72;
    }
    try {
      Util.arrayCopyNonAtomic(source, (short) 1, destination, (short) 0,
                              (short) 2);
      return (short) 0x6A73;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (destination[0] != 3 || destination[1] != 4 ||
          !sensitiveResultUnassigned()) return (short) 0x6A74;
    }
    try {
      Util.arrayCopyNonAtomic(source, (short) -1, destination, (short) 0,
                              (short) 1);
      return (short) 0x6A81;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (destination[0] != 3 || destination[1] != 4 ||
          !sensitiveResultUnassigned()) return (short) 0x6A82;
    }
    try {
      Util.arrayCopyNonAtomic(source, (short) 0, destination, (short) 1,
                              (short) 2);
      return (short) 0x6A75;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (destination[0] != 3 || destination[1] != 4 ||
          !sensitiveResultUnassigned()) return (short) 0x6A76;
    }
    byte[] invalidOverlap = { 7, 8, 9, 10 };
    try {
      Util.arrayCopyNonAtomic(invalidOverlap, (short) 0, invalidOverlap,
                              (short) 3, (short) 2);
      return (short) 0x6A83;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (invalidOverlap[0] != 7 || invalidOverlap[1] != 8 ||
          invalidOverlap[2] != 9 || invalidOverlap[3] != 10 ||
          !sensitiveResultUnassigned()) return (short) 0x6A84;
    }
    try {
      Util.arrayCopyNonAtomic(null, (short) 0, destination, (short) 0,
                              (short) 0);
      return (short) 0x6A77;
    } catch (NullPointerException expected) {
      if (!sensitiveResultUnassigned()) return (short) 0x6A78;
    }
    try {
      Util.arrayCopyNonAtomic(source, (short) 0, null, (short) 0,
                              (short) 0);
      return (short) 0x6A87;
    } catch (NullPointerException expected) {
      if (!sensitiveResultUnassigned()) return (short) 0x6A88;
    }
    if (Util.arrayCopyNonAtomic(source, (short) 2, destination, (short) 2,
                                (short) 0) != 2) return (short) 0x6A79;
    SensitiveResult.assertEquals((short) 2);

    byte[] overlap = { 1, 2, 3, 4 };
    Util.arrayCopyNonAtomic(overlap, (short) 0, overlap, (short) 1,
                            (short) 3);
    if (overlap[0] != 1 || overlap[1] != 1 || overlap[2] != 2 ||
        overlap[3] != 3) return (short) 0x6A7A;

    byte[] fill = { 5, 6 };
    try {
      Util.arrayFillNonAtomic(fill, (short) 0, (short) -1, (byte) 9);
      return (short) 0x6A7B;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (fill[0] != 5 || fill[1] != 6 ||
          !sensitiveResultUnassigned()) return (short) 0x6A7C;
    }
    try {
      Util.arrayFillNonAtomic(fill, (short) -1, (short) 1, (byte) 9);
      return (short) 0x6A85;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (fill[0] != 5 || fill[1] != 6 ||
          !sensitiveResultUnassigned()) return (short) 0x6A86;
    }
    try {
      Util.arrayFillNonAtomic(fill, (short) 1, (short) 2, (byte) 9);
      return (short) 0x6A89;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (fill[0] != 5 || fill[1] != 6 ||
          !sensitiveResultUnassigned()) return (short) 0x6A8A;
    }
    try {
      Util.arrayFillNonAtomic(null, (short) 0, (short) 0, (byte) 9);
      return (short) 0x6A7D;
    } catch (NullPointerException expected) {
      if (!sensitiveResultUnassigned()) return (short) 0x6A7E;
    }
    if (Util.arrayFillNonAtomic(fill, (short) 2, (short) 0, (byte) 9) != 2)
      return (short) 0x6A7F;
    SensitiveResult.assertEquals((short) 2);
    return (short) 0x6A70;
  }

  public short sensitiveCopy() {
    byte[] source = { 0x12, 0x34 };
    byte[] destination = { 0, 0 };
    return Util.arrayCopyNonAtomic(source, (short)0, destination, (short)0,
                                   (short)2);
  }

  public short sensitiveObjectResult() {
    JCSystem.getAID();
    return (short) 0x6A57;
  }

  public byte[] sensitiveGlobalArrayResult() {
    byte[] result = (byte[]) JCSystem.makeGlobalArray(
        JCSystem.ARRAY_TYPE_BYTE, (short) 1);
    result[0] = 0x6D;
    return result;
  }

  public short sensitiveKeyBuilderResult() {
    AESKey key = (AESKey) KeyBuilder.buildKey(
        KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
    try {
      SensitiveResult.assertEquals(key);
      return (short) 0x6A73;
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A74;
    }
  }

  public short sensitiveFailedKeyBuilderResult() {
    AID own = JCSystem.getAID();
    try {
      KeyBuilder.buildKey((byte) 0x7F, KeyBuilder.LENGTH_AES_128, false);
      return (short) 0x6A76;
    } catch (CryptoException unsupportedKeyType) {
      try {
        SensitiveResult.assertEquals(own);
        return (short) 0x6A77;
      } catch (SecurityException staleSensitiveResultCleared) {
        return (short) 0x6A75;
      }
    }
  }

  public short sensitivePinResults() {
    OwnerPIN ownerPIN = new OwnerPIN((byte) 3, (byte) 4);
    PIN pin = ownerPIN;
    try {
      if (pin.getTriesRemaining() != 3) return (short) 0x6A7B;
      SensitiveResult.assertEquals((short) 3);
      byte[] correct = { 0x12, 0x34 };
      byte[] incorrect = { 0x12, 0x35 };
      ownerPIN.update(correct, (short) 0, (byte) correct.length);
      if (!pin.check(correct, (short) 0, (byte) correct.length))
        return (short) 0x6A7B;
      SensitiveResult.assertTrue();
      if (!pin.isValidated()) return (short) 0x6A7B;
      SensitiveResult.assertTrue();
      if (pin.check(incorrect, (short) 0, (byte) incorrect.length))
        return (short) 0x6A7B;
      SensitiveResult.assertFalse();
      if (pin.getTriesRemaining() != 2) return (short) 0x6A7B;
      SensitiveResult.assertEquals((short) 2);
      pin.reset();
      if (pin.isValidated()) return (short) 0x6A7B;
      SensitiveResult.assertFalse();
      return (short) 0x6A7C;
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A7D;
    }
  }

  public short sensitivePinVirtualResults() {
    OwnerPIN pin = new OwnerPIN((byte) 3, (byte) 4);
    byte[] correct = { 0x12, 0x34 };
    byte[] incorrect = { 0x12, 0x35 };
    try {
      pin.update(correct, (short) 0, (byte) correct.length);
      if (pin.getTriesRemaining() != 3) return (short) 0x6A81;
      SensitiveResult.assertEquals((short) 3);
      if (!pin.check(correct, (short) 0, (byte) correct.length))
        return (short) 0x6A81;
      SensitiveResult.assertTrue();
      if (!pin.isValidated()) return (short) 0x6A81;
      SensitiveResult.assertTrue();
      if (pin.check(incorrect, (short) 0, (byte) incorrect.length))
        return (short) 0x6A81;
      SensitiveResult.assertFalse();
      return (short) 0x6A82;
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A83;
    }
  }

  public short sensitiveOwnerPinXResults() {
    byte stage = 1;
    try {
      OwnerPINx pin = (OwnerPINx) OwnerPINBuilder.buildOwnerPIN(
          (byte) 3, (byte) 4, OwnerPINBuilder.OWNER_PIN_X);
      stage = 2;
      if (pin.getTryLimit() != 3) return (short) 0x6A7E;
      stage = 3;
      SensitiveResult.assertEquals((short) 3);
      stage = 4;
      OwnerPINxWithPredecrement predecrement =
          (OwnerPINxWithPredecrement) OwnerPINBuilder.buildOwnerPIN(
              (byte) 3, (byte) 4,
              OwnerPINBuilder.OWNER_PIN_X_WITH_PREDECREMENT);
      stage = 5;
      if (predecrement.decrementTriesRemaining() != 2)
        return (short) 0x6A7E;
      stage = 6;
      SensitiveResult.assertEquals((short) 2);
      return (short) 0x6A7F;
    } catch (SecurityException missingSensitiveResult) {
      return (short) (0x6A90 + stage);
    }
  }

  public short sensitiveRandomDataResults() {
    try {
      RandomData random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
      if (random.getAlgorithm() != RandomData.ALG_SECURE_RANDOM)
        return (short) 0x6A84;
      SensitiveResult.assertEquals((short) RandomData.ALG_SECURE_RANDOM);
      byte[] output = new byte[8];
      if (random.nextBytes(output, (short) 2, (short) 4) != 6)
        return (short) 0x6A84;
      SensitiveResult.assertEquals((short) 6);
      return (short) 0x6A85;
    } catch (SecurityException missingSensitiveResult) {
      return (short) 0x6A86;
    }
  }

  public short sensitiveArrayCapabilityResults() {
    byte[] ordinary = new byte[4];
    if (SensitiveArrays.isIntegritySensitiveArraysSupported())
      return (short) 0x6A87;
    SensitiveResult.assertFalse();
    if (SensitiveArrays.isIntegritySensitive(ordinary))
      return (short) 0x6A87;
    SensitiveResult.assertFalse();
    return (short) 0x6A88;
  }

  public short sensitiveFailedCopy() {
    byte[] source = { 0x12, 0x34 };
    byte[] destination = { 0, 0 };
    try {
      Util.arrayCopyNonAtomic(source, (short)1, destination, (short)0,
                              (short)2);
      return (short)0x6A2C;
    } catch (ArrayIndexOutOfBoundsException expected) {
      return (short)0x0123;
    }
  }

  public short sensitiveAIDResults() {
    AID self = JCSystem.getAID();
    SensitiveResult.assertEquals(self);
    AID previous = JCSystem.getPreviousContextAID();
    SensitiveResult.assertEquals(previous);
    if (!self.equals(SERVICE_AID, (short)0, (byte)SERVICE_AID.length) ||
        previous == null ||
        !previous.equals(CLIENT_AID, (short)0, (byte)CLIENT_AID.length))
      return (short)0x6A32;
    if (!self.partialEquals(SERVICE_AID, (short)0, (byte)5))
      return (short)0x6A89;
    SensitiveResult.assertTrue();
    byte[] mismatched = {
      (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x03, 0x02
    };
    if (self.equals(mismatched, (short) 0, (byte) mismatched.length))
      return (short) 0x6A89;
    SensitiveResult.assertFalse();
    if (!self.equals(self)) return (short) 0x6A89;
    SensitiveResult.assertTrue();
    if (!self.RIDEquals(previous)) return (short) 0x6A89;
    SensitiveResult.assertTrue();
    if (self.RIDEquals(null)) return (short) 0x6A89;
    SensitiveResult.assertFalse();
    return (short)0x6A31;
  }

  public short sensitiveAtomicUtilResults() {
    byte[] source = { 1, 2 };
    byte[] destination = { 0, 0 };
    try {
      Util.arrayCopy(source, (short) 0, destination, (short) 0, (short) -1);
      return (short) 0x6A3E;
    } catch (ArrayIndexOutOfBoundsException expected) {
      if (!sensitiveResultUnassigned()) return (short) 0x6A3F;
    }

    short copied = Util.arrayCopy(source, (short) 0, destination,
                                  (short) 0, (short) 2);
    if (copied != 2) return (short) 0x6A40;
    SensitiveResult.assertEquals(copied);

    short filled = Util.arrayFill(destination, (short) 0, (short) 2,
                                  (byte) 1);
    if (filled != 2) return (short) 0x6A41;
    SensitiveResult.assertEquals(filled);

    byte comparison = Util.arrayCompare(source, (short) 0, destination,
                                        (short) 0, (short) 2);
    if (comparison != 1) return (short) 0x6A42;
    SensitiveResult.assertEquals((short) 1);
    return (short) 0x6A3D;
  }

  // RV-20261106-02: depth 0 throws. Otherwise call the sibling client applet
  // back; the nested callback returns the sibling Shareable (F-01).
  public short bounce(short depth) {
    if (depth == 0) CryptoException.throwIt((short) 0x4321);
    AID sibling = JCSystem.lookupAID(CLIENT_SIBLING_AID, (short) 0,
                                     (byte) CLIENT_SIBLING_AID.length);
    if (sibling == null) return (short) 0x6F51;
    Echo peer = (Echo) JCSystem.getAppletShareableInterfaceObject(sibling, (byte) 0x5C);
    if (peer == null) return (short) 0x6F52;
    return peer.bounce((short) (depth - 1));
  }

  private Echo clientPeer() {
    AID sibling = JCSystem.lookupAID(CLIENT_SIBLING_AID, (short) 0,
                                     (byte) CLIENT_SIBLING_AID.length);
    return sibling == null ? null
        : (Echo) JCSystem.getAppletShareableInterfaceObject(sibling, (byte) 0x5C);
  }

  // F-01: the client callback throws; this frame catches it and reports. The
  // client's frame stays suspended with its operands during the nested call.
  public short bounceCaught(short depth) {
    Echo peer = clientPeer();
    if (peer == null) return 0;
    try {
      peer.bounce((short) 0x7D);
      return 1;
    } catch (CryptoException e) {
      return e.getReason() == (short) 0x4321 ? (short) 7 : (short) 3;
    } catch (SecurityException e) {
      return 4;
    }
  }

  // F-01: int and reference returns of a callback into the suspended client.
  public int bounceInt(short depth) {
    Echo peer = clientPeer();
    return peer == null ? 0x6F520000 : peer.bounceInt(depth);
  }

  public Shareable bounceRef(short depth) {
    Echo peer = clientPeer();
    return peer == null ? null : peer.bounceRef(depth);
  }

  // C12-09: call the retained, library-implemented client Shareable back with
  // the client's array. (Acquiring it here would return null, as the client is
  // on the call stack.) The library frame compares the argument with a
  // client-owned field holding the same array: 1 when they alias.
  public short reenterLibrarySame(byte[] value) {
    if (!(keptClientShareable instanceof LibPeek)) return (short) 0x6F55;
    return ((LibPeek) keptClientShareable).same(value) ? (short) 1 : (short) 0;
  }

  public short noSensitiveApi() {
    return (short)0x6A33;
  }

  public void makeExternalAccessDigest(Object[] transfer, boolean externalAccess) {
    MessageDigest digest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256,
                                                     externalAccess);
    if (externalAccess) externalDigest = digest;
    transfer[0] = digest;
  }

  public void getExternalAccessDigest(Object[] transfer) {
    transfer[0] = externalDigest;
  }

  public void makeExternalAccessSignature(Object[] transfer) {
    transfer[0] = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, true);
  }

  // kind: 0 Checksum, 1 Cipher, 2 Signature, 3 KeyAgreement, 4 InitializedMessageDigest, 5 initialized AES verifier.
  public void makeExternalAccessEngine(Object[] transfer, byte kind, boolean externalAccess) {
    if (kind == 0) {
      transfer[0] = Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, externalAccess);
    } else if (kind == 1) {
      transfer[0] = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, externalAccess);
    } else if (kind == 2) {
      transfer[0] = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, externalAccess);
    } else if (kind == 3) {
      transfer[0] = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, externalAccess);
    } else if (kind == 5) {
      AESKey key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
                                                KeyBuilder.LENGTH_AES_128, false);
      key.setKey(new byte[16], (short) 0);
      Signature verifier = Signature.getInstance(Signature.ALG_AES_MAC_128_NOPAD,
                                                 externalAccess);
      verifier.init(key, Signature.MODE_VERIFY);
      transfer[0] = verifier;
    } else {
      transfer[0] = MessageDigest.getInitializedMessageDigestInstance(
          MessageDigest.ALG_SHA_256, externalAccess);
    }
  }

  public short externalAccessCrypto(byte phase) {
    if (phase == 0) {
      externalDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, true);
      InitializedMessageDigest initialized =
          MessageDigest.getInitializedMessageDigestInstance(
              MessageDigest.ALG_SHA_256, true);
      Checksum checksum = Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, true);
      KeyAgreement agreement = KeyAgreement.getInstance(
          KeyAgreement.ALG_EC_SVDP_DH_PLAIN, true);
      if (initialized.getAlgorithm() != MessageDigest.ALG_SHA_256 ||
          checksum.getAlgorithm() != Checksum.ALG_ISO3309_CRC16 ||
          agreement.getAlgorithm() != KeyAgreement.ALG_EC_SVDP_DH_PLAIN) {
        return (short) 0x6A7F;
      }
      Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, true);
      Cipher.getInstance(Cipher.CIPHER_AES_CBC, Cipher.PAD_NOPAD, true);
      Signature.getInstance(Signature.ALG_ECDSA_SHA_256, true);
      Signature.getInstance(MessageDigest.ALG_SHA_256,
                            Signature.SIG_CIPHER_ECDSA, Cipher.PAD_NULL, true);
      Signature.getInstance((byte) 0, (byte) 21, Cipher.PAD_NULL, true);
    }
    if (phase == 0 || phase == 3) {
      byte[] first = { 0x12 };
      externalDigest.update(first, (short) 0, (short) 1);
      return (short) 0x6A80;
    }
    if (phase != 1 && phase != 2) return (short) 0x6A7E;
    byte[] last = { 0x34 };
    byte[] output = new byte[32];
    externalDigest.update(last, (short) 0, (short) 1);
    short length = externalDigest.doFinal(last, (short) 0, (short) 0,
                                          output, (short) 0);
    byte[] expected = phase == 1 ? new byte[] {
      0x3a, 0x10, 0x3a, 0x4e, 0x57, 0x29, (byte)0xad, 0x68,
      (byte)0xc0, 0x2a, 0x67, (byte)0x8a, (byte)0xe3, (byte)0x9a,
      (byte)0xcc, (byte)0xfb, (byte)0xc0, (byte)0xae, 0x20, (byte)0x80,
      (byte)0x96, 0x43, 0x74, 0x01, (byte)0xb7, (byte)0xce, (byte)0xab,
      0x63, (byte)0xcc, (byte)0xa0, 0x62, 0x2f
    } : new byte[] {
      0x4b, 0x22, 0x77, 0x77, (byte)0xd4, (byte)0xdd, 0x1f, (byte)0xc6,
      0x1c, 0x6f, (byte)0x88, 0x4f, 0x48, 0x64, 0x1d, 0x02,
      (byte)0xb4, (byte)0xd1, 0x21, (byte)0xd3, (byte)0xfd, 0x32,
      (byte)0x8c, (byte)0xb0, (byte)0x8b, 0x55, 0x31, (byte)0xfc,
      (byte)0xac, (byte)0xda, (byte)0xbf, (byte)0x8a
    };
    if (length != expected.length) return (short) 0x6A7D;
    for (short index = 0; index < length; index++) {
      if (output[index] != expected[index]) return (short) 0x6A7C;
    }
    return phase == 1 ? (short) 0x6A81 : (short) 0x6A82;
  }

  public short sensitiveDigestResult() {
    MessageDigest digest = MessageDigest.getInstance(
        MessageDigest.ALG_SHA_256, false);
    byte[] input = { 0x12, 0x34 };
    byte[] output = new byte[32];
    byte[] expected = {
      0x3a, 0x10, 0x3a, 0x4e, 0x57, 0x29, (byte)0xad, 0x68,
      (byte)0xc0, 0x2a, 0x67, (byte)0x8a, (byte)0xe3, (byte)0x9a,
      (byte)0xcc, (byte)0xfb, (byte)0xc0, (byte)0xae, 0x20, (byte)0x80,
      (byte)0x96, 0x43, 0x74, 0x01, (byte)0xb7, (byte)0xce, (byte)0xab,
      0x63, (byte)0xcc, (byte)0xa0, 0x62, 0x2f
    };
    short length = digest.doFinal(input, (short)0, (short)input.length,
                                  output, (short)0);
    if (length != expected.length) return (short)0;
    for (short index = 0; index < length; index++) {
      if (output[index] != expected[index]) return (short)0;
    }
    return length;
  }

  public short sensitiveDigestFailure() {
    MessageDigest digest = MessageDigest.getInstance(
        MessageDigest.ALG_SHA_256, false);
    byte[] input = { 0x12, 0x34 };
    byte[] output = new byte[32];
    try {
      digest.doFinal(input, (short)1, (short)2, output, (short)0);
      return (short)0x6A3C;
    } catch (ArrayIndexOutOfBoundsException expected) {
      return (short)0x6A3D;
    }
  }

  public short sensitiveCipherResult() {
    try {
      AESKey key = (AESKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
      byte[] keyData = new byte[16];
      key.setKey(keyData, (short)0);
      Cipher cipher = Cipher.getInstance(
          Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
      cipher.init(key, Cipher.MODE_ENCRYPT);
      byte[] input = new byte[16];
      byte[] output = new byte[32];
      short updated = cipher.update(input, (short)0, (short)16,
                                    output, (short)0);
      if (updated != 16) return (short)0x6A41;
      try {
        SensitiveResult.assertEquals(updated);
      } catch (SecurityException missingUpdateResult) {
        return (short)0x6A45;
      }
      return cipher.doFinal(input, (short)0, (short)16, output, (short)16);
    } catch (SecurityException runtimeSecurityFailure) {
      return (short)0x6A46;
    }
  }

  public short sensitiveSignatureResult() {
    try {
      AESKey key = (AESKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
      byte[] keyData = new byte[16];
      key.setKey(keyData, (short)0);
      byte[] input = new byte[16];
      byte[] mac = new byte[16];
      Signature signer = Signature.getInstance(
          Signature.ALG_AES_MAC_128_NOPAD, false);
      signer.init(key, Signature.MODE_SIGN);
      short macLength = signer.sign(input, (short)0, (short)input.length,
                                    mac, (short)0);
      try {
        SensitiveResult.assertEquals(macLength);
      } catch (SecurityException missingSignResult) {
        return (short)0x6A53;
      }
      Signature verifier = Signature.getInstance(
          Signature.ALG_AES_MAC_128_NOPAD, false);
      verifier.init(key, Signature.MODE_VERIFY);
      boolean valid = verifier.verify(input, (short)0, (short)input.length,
                                      mac, (short)0, macLength);
      return valid ? (short)1 : (short)0;
    } catch (SecurityException signatureSecurityFailure) {
      return (short)0x6A54;
    }
  }

  public short sensitiveSignatureMismatchResult() {
    AESKey key = (AESKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
    byte[] keyData = new byte[16];
    key.setKey(keyData, (short)0);
    byte[] input = new byte[16];
    byte[] mac = new byte[16];
    Signature signer = Signature.getInstance(
        Signature.ALG_AES_MAC_128_NOPAD, false);
    signer.init(key, Signature.MODE_SIGN);
    short macLength = signer.sign(input, (short)0, (short)input.length,
                                  mac, (short)0);
    mac[0] = (byte)(mac[0] ^ 1);
    Signature verifier = Signature.getInstance(
        Signature.ALG_AES_MAC_128_NOPAD, false);
    verifier.init(key, Signature.MODE_VERIFY);
    boolean valid = verifier.verify(input, (short)0, (short)input.length,
                                    mac, (short)0, macLength);
    return valid ? (short)0 : (short)1;
  }

  // #1: the client's array, stored in a library static from the client
  // context, must stay behind the firewall when this context reads it.
  public short readRegistryArray() {
    Object value = Registry.get();
    try {
      return (short) (0x7100 | (((byte[]) value)[0] & 0x7F) | 0x80);
    } catch (SecurityException expected) {
      return (short) 0x7101;
    } catch (NullPointerException missing) {
      return (short) 0x7102;
    } catch (ClassCastException wrongObject) {
      return (short) 0x7103;
    }
  }

  // Candidate 2: the holder is client-owned; neither it nor the array a library
  // frame stored in its field may be readable from this context.
  public short readRegistryHolderField() {
    Object value = Registry.get();
    try {
      return (short) (0x7200 | (((sio.contract.Holder) value).f[0] & 0x7F) | 0x80);
    } catch (SecurityException expected) {
      return (short) 0x7201;
    } catch (NullPointerException missing) {
      return (short) 0x7202;
    } catch (ClassCastException wrongObject) {
      return (short) 0x7203;
    }
  }

  // A1/RTK-01 handle collision: this service owns many arrays, so one of them
  // sits at the same raw handle as the client's array. A read of the client's
  // library static must throw SecurityException; it must not resolve the
  // handle in this service's heap (0x7AA1) or return the client's byte (0x7ADC).
  private Object[] collisionArrays;

  public short collideRegistryArray() {
    if (collisionArrays == null) {
      Object[] holder = new Object[48];
      for (short i = 0; i < (short) holder.length; i++) {
        holder[i] = new byte[] {(byte) 0x21};
      }
      collisionArrays = holder;
    }
    Object value = Registry.get();
    try {
      return (short) (0x7A00 | (((byte[]) value)[0] & 0x7F) | 0x80);
    } catch (SecurityException expected) {
      return (short) 0x7A01;
    } catch (NullPointerException missing) {
      return (short) 0x7A02;
    } catch (ClassCastException wrongObject) {
      return (short) 0x7A03;
    }
  }

  // A1 write direction: the service stores its own array in the library
  // static; the client must not be able to read it.
  public void putRegistryArray() {
    Registry.put(new byte[] {0x33});
  }

  // A1 (global Object[]): the entry was stored by the client through library
  // code; reading it through the same library code here must not succeed.
  public short readGlobalRegistryEntry(Object[] global) {
    try {
      Object value = Registry.getAt(global);
      return (short) (0x7F00 | (((byte[]) value)[0] & 0x7F) | 0x80);
    } catch (SecurityException expected) {
      return (short) 0x7F01;
    } catch (NullPointerException missing) {
      return (short) 0x7F02;
    } catch (ClassCastException wrongObject) {
      return (short) 0x7F03;
    }
  }

  private Object[] transientKeep;

  public void keepTransient(Object value) {
    if (transientKeep == null) {
      transientKeep = (Object[]) JCSystem.makeTransientObjectArray(
          (short) 1, JCSystem.CLEAR_ON_RESET);
    }
    transientKeep[0] = value;
  }

  public boolean transientKeepIsNull() {
    return transientKeep[0] == null;
  }

  public void keepInGlobal(Object[] global, Object value) {
    global[0] = value;
  }

  // #19: reads the library static after the client changed it.
  public boolean registryIsEmpty() {
    return Registry.isEmpty();
  }

  // #9: CLEAR_ON_DESELECT data is accessible only while this applet is the
  // selected one; here the client is selected.
  public short touchDeselectTransient() {
    try {
      deselectTransient[0] = 1;
      return (short) 0x7201;
    } catch (SecurityException expected) {
      return (short) 0x7200;
    }
  }

  // #10 and B: exceptions raised here must reach the client unchanged.
  public short throwIso(short reason) {
    ISOException.throwIt(reason);
    return 0;
  }

  public void storeCreatedObject() {
    createdObjectSlot[0] = new Object();
  }

  public boolean createdObjectIsNull() {
    return createdObjectSlot[0] == null;
  }

  public short raiseVmArrayIndex() {
    byte[] value = new byte[1];
    value[(short) (value.length + 1)] = 0;
    return 0;
  }

  public short raiseNativeCrypto() {
    KeyBuilder.buildKey((byte) 0x7F, (short) 128, false);
    return 0;
  }

  public short throwSecurityException() {
    throw new SecurityException();
  }

  public short rejectForeignException(RuntimeException exception) {
    try {
      throw exception;
    } catch (SecurityException expected) {
      return (short) 0x6A6D;
    } catch (RuntimeException wronglyAccepted) {
      return (short) 0x6A6E;
    }
  }

  private static Object retainedJcreException;

  public short retainJcreException(RuntimeException exception) {
    try {
      retainedJcreException = exception;
      retainedJcreException = null;
      return (short) 0x6A75;
    } catch (SecurityException refused) {
      return (short) 0x6A74;
    }
  }

  public short touchDeselectTransientNative() {
    byte refused = 0;
    try {
      Util.arrayFillNonAtomic(deselectTransient, (short) 0, (short) 1, (byte) 1);
    } catch (SecurityException expected) {
      refused |= 1;
    }
    try {
      Util.arrayCompare(deselectTransient, (short) 0, deselectTransient,
          (short) 0, (short) 1);
    } catch (SecurityException expected) {
      refused |= 2;
    }
    try {
      MessageDigest digest = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
      digest.doFinal(deselectTransient, (short) 0, (short) 1, new byte[32], (short) 0);
    } catch (SecurityException expected) {
      refused |= 4;
    }
    try {
      byte[] value = {(byte) 7};
      ArrayLogic.arrayFillGeneric(deselectTransient, (short) 0, (short) 1, value, (short) 0);
    } catch (SecurityException expected) {
      refused |= 8;
    }
    try {
      Util.arrayCopyNonAtomic(new byte[1], (short) 0, deselectTransient, (short) 0, (short) 1);
    } catch (SecurityException expected) {
      refused |= 0x10;
    }
    // FW-25 item 2: OwnerPINx raw PIN arrays (check and update).
    OwnerPINxWithPredecrement deselectPin =
        (OwnerPINxWithPredecrement) OwnerPINBuilder.buildOwnerPIN(
            (byte) 3, (byte) 1, OwnerPINBuilder.OWNER_PIN_X_WITH_PREDECREMENT);
    byte pinRefused = 0;
    try {
      deselectPin.update(deselectTransient, (short) 0, (byte) 1);
    } catch (SecurityException expected) {
      pinRefused |= 1;
    }
    try {
      deselectPin.decrementTriesRemaining();
      deselectPin.check(deselectTransient, (short) 0, (byte) 1);
    } catch (SecurityException expected) {
      pinRefused |= 2;
    }
    if (pinRefused == 3) refused |= 0x40;
    // FW-25 item 3: the service's TRANSIENT_DESELECT key is unusable while
    // another applet is selected (setKey and Cipher.init both refused).
    byte keyRefused = 0;
    try {
      deselectKey.setKey(new byte[16], (short) 0);
    } catch (SecurityException expected) {
      keyRefused |= 1;
    }
    try {
      Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false)
          .init(deselectKey, Cipher.MODE_ENCRYPT);
    } catch (SecurityException expected) {
      keyRefused |= 2;
    } catch (CryptoException uninitialized) {
      // not refused by the firewall
    }
    if (keyRefused == 3) refused |= 0x80;
    return (short) (0x7200 | 0x20 | (refused & 0xFF)); // byte is signed
  }

  public short useDeselectKeysNative() {
    byte refused = 0;
    byte[] value = new byte[32];
    value[0] = (byte) 0x80;
    try { deselectRsaKey.setP(value, (short) 0, (short) 32); }
    catch (SecurityException expected) { refused |= 1; }
    try { deselectEcKey.setS(value, (short) 0, (short) 32); }
    catch (SecurityException expected) { refused |= 2; }
    try { KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH, false).init(deselectEcKey); }
    catch (SecurityException expected) { refused |= 4; }
    catch (CryptoException notRefused) { }
    try { Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false).init(deselectEcKey, Signature.MODE_SIGN); }
    catch (SecurityException expected) { refused |= 8; }
    catch (CryptoException notRefused) { }
    try { Signature.getInstance(Signature.ALG_RSA_SHA_256_PKCS1, false).init(deselectRsaKey, Signature.MODE_SIGN); }
    catch (SecurityException expected) { refused |= 0x10; }
    catch (CryptoException notRefused) { }
    try {
      ECPublicKey ecPublic = (ECPublicKey) KeyBuilder.buildKey(
          KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
      new KeyPair(ecPublic, deselectEcKey).genKeyPair();
    } catch (SecurityException expected) {
      refused |= 0x20;
    } catch (CryptoException notRefused) {
    }
    return (short) (0x7400 | (refused & 0xFF));
  }

  public short throwCryptoException() {
    CryptoException.throwIt((short) 0x1234);
    return (short) 0;
  }

  public short throwArrayIndexOutOfBoundsException() {
    throw new ArrayIndexOutOfBoundsException();
  }

  public short inspectInheritedInterfaces() {
    Object inherited = new InheritedMarker();
    if (!(inherited instanceof LocalMarker)) return (short) 0x6A68;
    if (!(inherited instanceof sio.contract.RootMarker)) {
      return (short) 0x6A69;
    }
    LocalMarker local = (LocalMarker) inherited;
    sio.contract.RootMarker imported = (sio.contract.RootMarker) inherited;
    return local != null && imported != null ? (short) 0x6A6A : (short) 0x6A6B;
  }

  public short inspectPrivateArray(byte[] value) {
    byte[] forwarded = value;
    try {
      return (short) forwarded.length;
    } catch (SecurityException expected) {
      return (short) 0x5A31;
    }
  }

  public short inspectPrivateArrayNative(byte[] value) {
    byte[] destination = new byte[1];
    try {
      Util.arrayCopyNonAtomic(value, (short) 0, destination, (short) 0,
                              (short) 1);
      return (short) 0x6B36;
    } catch (SecurityException expected) {
      return (short) 0x6B37;
    }
  }

  public short inspectGlobalReference(Object[] values) {
    try {
      Object value = values[0];
      if (value == null) {
        return (short)0x6B01;
      }
      // Client and service applet instances commonly occupy the same compact
      // slot in their separate package heaps. Owner provenance must keep
      // those distinct objects unequal across this SIO boundary.
      if (value == this) {
        return (short)0x6B30;
      }
      if (retainedForeignStatic == value) {
        return (short)0x6B36;
      }
      value.equals(this);
      return (short)0x6B02;
    } catch (SecurityException expected) {
      return (short)0x6B31;
    }
  }

  public short retainForeignReference(Object[] values) {
    Object foreign = values[0];
    Object foreignArray = values[1];
    boolean staticStored = false;
    boolean instanceStored = false;
    boolean arrayStored = false;
    boolean arrayRetained = false;
    short failures = 0;
    try {
      retainedForeignStatic = foreign;
      staticStored = retainedForeignStatic == foreign;
    } catch (SecurityException denied) {
      // A normal applet object is not a temporary JCRE object.
    }
    try {
      retainedForeignInstance = new ForeignReferenceHolder(foreign);
      instanceStored = retainedForeignInstance.value == foreign;
    } catch (SecurityException denied) {
      // The receiver is owned here; only the stored value is foreign.
    }
    try {
      Object[] local = new Object[1];
      try {
        local[0] = foreignArray;
        arrayStored = local[0] != null;
      } catch (SecurityException denied) {
        failures |= 4;
      }
      try {
        retainedForeignArray = local;
        arrayRetained = retainedForeignArray == local;
      } catch (SecurityException denied) {
        failures |= 8;
      }
    } catch (SecurityException denied) {
      failures |= 4;
    }
    if (!staticStored) failures |= 1;
    if (!instanceStored) failures |= 2;
    if (!arrayStored) failures |= 4;
    if (!arrayRetained) failures |= 8;
    return (short)(0x6B40 | failures);
  }

  public short inspectForeignOneShot(Object value) {
    javacard.security.MessageDigest digest;
    try {
      digest = (javacard.security.MessageDigest) value;
    } catch (ClassCastException e) {
      return (short) 0x6A4D;
    }
    try {
      digest.getAlgorithm();
      return (short) 0x6A4C;
    } catch (SecurityException e) {
      return (short) 0x6A4B;
    }
  }

  public short clearRetainedForeignReferences() {
    retainedForeignStatic = null;
    retainedForeignInstance = null;
    retainedForeignArray = null;
    return (short)0x6B60;
  }

  public Object getRetainedForeignArray() {
    return retainedForeignArray[0];
  }

  public boolean retainedForeignArrayIsNull() {
    return retainedForeignArray == null;
  }

  public boolean retainedForeignArrayIsEmpty() {
    return retainedForeignArray == null || retainedForeignArray[0] == null;
  }

  public void clearRetainedForeignArray() {
    if (retainedForeignArray != null) retainedForeignArray[0] = null;
  }

  public byte[] echoArray(byte[] value) {
    return value;
  }

  public boolean sameReference(byte[] reference) {
    if (reference == null) {
      return true;
    }
    return reference == reference;
  }

  public boolean sameReferences(byte[] left, byte[] right) {
    return left == right;
  }

  public short inspectForeignCast(Object value) {
    try {
      Probe ignored = (Probe) value;
      return (short)0x6B33;
    } catch (SecurityException expected) {
      return (short)0x6B32;
    }
  }

  public short inspectForeignInstanceof(Object value) {
    try {
      return value instanceof Probe ? (short)0x6B34 : (short)0x6B35;
    } catch (SecurityException expected) {
      return (short)0x6B32;
    }
  }

  private Shareable keptClientShareable;
  private Shareable ownFieldShareable;

  public void keepClientShareable(Shareable value) {
    keptClientShareable = value;
  }

  private LibPeek keptClientLibPeek;

  public void keepClientLibPeek(LibPeek value) {
    keptClientLibPeek = value;
  }

  public short reenterLibrarySameTyped(byte[] value) {
    if (keptClientLibPeek == null) return (short) 0x6F56;
    return keptClientLibPeek.same(value) ? (short) 1 : (short) 0;
  }

  public short reenterLibrarySameLookup(byte[] value) {
    AID client = JCSystem.lookupAID(CLIENT_AID, (short) 0,
                                    (byte) CLIENT_AID.length);
    if (client == null) return (short) 0x6F57;
    LibPeek peer = (LibPeek) JCSystem.getAppletShareableInterfaceObject(
        client, (byte) 0x5E);
    if (peer == null) return (short) 0x6F58;
    return peer.same(value) ? (short) 1 : (short) 0;
  }

  public boolean clientShareableStillKept() {
    return keptClientShareable != null;
  }

  public short retainShareableReference(Shareable value) {
    Shareable[] references = new Shareable[1];
    try {
      references[0] = value;
      return references[0] == value ? (short)0x6B50 : (short)0x6B51;
    } catch (ArrayStoreException incompatibleType) {
      return (short)0x6B52;
    }
  }

  public short rejectIncompatibleShareableReference(Object value) {
    Object[] references = new Shareable[1];
    try {
      references[0] = value;
      return (short)0x6B51;
    } catch (ArrayStoreException incompatibleType) {
      return (short)0x6B52;
    }
  }

  public void process(APDU apdu) {}
}

final class ForeignReferenceHolder {
  Object value;

  ForeignReferenceHolder(Object value) {
    this.value = value;
  }
}
