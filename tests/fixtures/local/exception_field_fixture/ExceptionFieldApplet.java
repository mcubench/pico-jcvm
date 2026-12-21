package exfield;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.CardException;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.OwnerPINBuilder;
import javacard.framework.OwnerPINx;
import javacard.framework.PIN;
import javacard.framework.SensitiveArrays;
import javacard.framework.SystemException;
import javacard.framework.PINException;
import javacard.framework.UserException;
import javacard.framework.AID;
import javacard.framework.Util;
import javacardx.framework.util.ArrayLogic;
import javacardx.security.SensitiveResult;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.HMACKey;
import javacard.security.InitializedMessageDigest;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacard.security.MessageDigest;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * RV-20261106-30: custom exceptions whose first instance field is a byte,
 * short, int or reference. INS 01 P1=kind P2=mode throws one:
 * mode 0 catches it by its exact class, mode 1 by RuntimeException, and
 * mode 2 leaves it uncaught (the card answers 6F00). INS 02 answers 01 so a
 * following APDU can be checked. INS 03 P1=0 (CardException) or 1
 * (CardRuntimeException) writes a new reason inside a transaction and aborts it;
 * the reason is outside transactions, so the answer is its new low byte (34).
 */
public final class ExceptionFieldApplet extends Applet {
  static final class ByteFirst extends RuntimeException {
    byte value = (byte) 0x5A;
  }

  static final class ShortFirst extends RuntimeException {
    short value = (short) 0x1234;
  }

  static final class IntFirst extends RuntimeException {
    int value = 0x12345678;
  }

  static final class RefFirst extends RuntimeException {
    Object value = new byte[1];
  }

  public static void install(byte[] array, short offset, byte length) {
    new ExceptionFieldApplet().register();
  }

  private static RuntimeException create(byte kind) {
    switch (kind) {
      case 0: return new ByteFirst();
      case 1: return new ShortFirst();
      case 2: return new IntFirst();
      case 3: return new RefFirst();
      default: ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2); return null;
    }
  }

  private static byte exact(byte kind, RuntimeException thrown) {
    try {
      throw thrown;
    } catch (ByteFirst caught) {
      return kind == 0 && caught.value == (byte) 0x5A ? (byte) 1 : (byte) 0x10;
    } catch (ShortFirst caught) {
      return kind == 1 && caught.value == (short) 0x1234 ? (byte) 1 : (byte) 0x11;
    } catch (IntFirst caught) {
      return kind == 2 && caught.value == 0x12345678 ? (byte) 1 : (byte) 0x12;
    } catch (RefFirst caught) {
      return kind == 3 && caught.value instanceof byte[] ? (byte) 1 : (byte) 0x13;
    }
  }

  // OneShot getters: 1 = MessageDigest, 2 = Signature, 4 = Cipher, 8 = InitializedMessageDigest;
  // 0F when all match. Bits 0x10, 0x20, 0x40, 0x80 report a CryptoException while opening that kind.
  private static byte oneShotGetters() {
    byte result = 0;
    try {
      MessageDigest.OneShot digest = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
      if (digest.getAlgorithm() == MessageDigest.ALG_SHA_256 && digest.getLength() == 32) result |= 1;
      digest.close();
    } catch (CryptoException e) { result |= 0x10; }
    try {
      Signature.OneShot signature = Signature.OneShot.open(
          MessageDigest.ALG_SHA_256, Signature.SIG_CIPHER_ECDSA, Cipher.PAD_NULL);
      if (signature.getMessageDigestAlgorithm() == MessageDigest.ALG_SHA_256
          && signature.getCipherAlgorithm() == Signature.SIG_CIPHER_ECDSA
          && signature.getPaddingAlgorithm() == Cipher.PAD_NULL) result |= 2;
      signature.close();
    } catch (CryptoException e) { result |= 0x20; }
    try {
      Cipher.OneShot cipher = Cipher.OneShot.open(Cipher.CIPHER_AES_CBC, Cipher.PAD_NOPAD);
      if (cipher.getCipherAlgorithm() == Cipher.CIPHER_AES_CBC
          && cipher.getPaddingAlgorithm() == Cipher.PAD_NOPAD) result |= 4;
      cipher.close();
    } catch (CryptoException e) { result |= 0x40; }
    try {
      InitializedMessageDigest.OneShot initialized =
          InitializedMessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
      if (initialized.getAlgorithm() == MessageDigest.ALG_SHA_256
          && initialized.getLength() == 32) result |= 8;
      initialized.close();
    } catch (CryptoException e) { result |= (byte) 0x80; }
    return result;
  }

  // Signature.OneShot.getLength needs an initialised key: HMAC-SHA-256 gives 32.
  private static byte oneShotSignatureLength() {
    HMACKey key = (HMACKey) KeyBuilder.buildKey(KeyBuilder.TYPE_HMAC, (short) 256, false);
    key.setKey(new byte[32], (short) 0, (short) 32);
    Signature.OneShot signature = Signature.OneShot.open(
        MessageDigest.ALG_SHA_256, Signature.SIG_CIPHER_HMAC, Cipher.PAD_NULL);
    signature.init(key, Signature.MODE_SIGN);
    byte length = (byte) signature.getLength();
    signature.close();
    return length;
  }

  // SensitiveResult: every assertion kind after a call that produces the result.
  // A wrong assertion throws SecurityException (6F00); the answer is 1.
  private static byte sensitiveResults(byte[] buffer) {
    AID aid = JCSystem.getAID();
    SensitiveResult.assertEquals(aid);
    aid.equals(aid);
    SensitiveResult.assertTrue();
    aid.equals(buffer, (short) 0, (byte) 1); // false: buffer[0] is not the AID length
    SensitiveResult.assertFalse();
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    SensitiveResult.assertEquals(end);
    SensitiveResult.assertPositive();
    SensitiveResult.assertGreaterThan((short) 1);
    SensitiveResult.assertLessThan((short) 3);
    buffer[0] = 1; buffer[1] = 2;
    Util.arrayCompare(buffer, (short) 0, buffer, (short) 1, (short) 1);
    SensitiveResult.assertNegative();
    Util.arrayCompare(buffer, (short) 0, buffer, (short) 0, (short) 2);
    SensitiveResult.assertZero();
    SensitiveResult.reset();
    boolean rejected = false;
    try {
      SensitiveResult.assertZero();
    } catch (SecurityException expected) {
      rejected = true;
    }
    SensitiveResult.reset();
    return (byte) (rejected ? 1 : 0);
  }

  // ArrayLogic: 0 when every call returns what the Java Card API specifies,
  // otherwise the number of the first step that did not.
  private static byte arrayLogicSteps() {
    byte[] source = {1, 2, 3, 4};
    byte[] copy = new byte[4];
    Util.arrayCopy(source, (short) 0, copy, (short) 0, (short) 4);
    if (ArrayLogic.arrayCompareGeneric(source, (short) 0, copy, (short) 0, (short) 4) != 0) return 2;
    byte[] pattern = {9};
    if (ArrayLogic.arrayFillGeneric(copy, (short) 0, (short) 4, pattern, (short) 0) != 4
        || copy[0] != 9 || copy[3] != 9) return 3;
    if (ArrayLogic.arrayCompareGeneric(source, (short) 0, copy, (short) 0, (short) 4) >= 0) return 4;
    if (ArrayLogic.arrayFillGenericNonAtomic(copy, (short) 1, (short) 2, source, (short) 0) != 3
        || copy[0] != 9 || copy[1] != 1 || copy[2] != 1 || copy[3] != 9) return 5;
    byte[] wanted = {3};
    if (ArrayLogic.arrayFindGeneric(source, (short) 0, wanted, (short) 0) != 2) return 7;
    return 0;
  }

  // close(): a second close is harmless and a closed OneShot is refused with
  // CryptoException (ILLEGAL_USE). One bit per kind: 1 digest, 2 initialized digest,
  // 4 random, 8 signature, 0x10 cipher; 0x1F when all behave. A kind that
  // throws anything else sets its section number (1 to 5) in the top bits.
  private static byte oneShotClose() {
    byte result = 0;
    byte section = 0;
    try {
      section = 1;
      MessageDigest.OneShot digest = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
      digest.close(); digest.close();
      try { digest.getAlgorithm(); } catch (CryptoException e) { result |= 1; }
      try {
        digest.doFinal(null, (short) 0, (short) 0, null, (short) 0);
        return 0;
      } catch (CryptoException e) {
        if (e.getReason() != CryptoException.ILLEGAL_USE) return 0;
      }
      section = 2;
      InitializedMessageDigest.OneShot initialized =
          InitializedMessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
      initialized.close(); initialized.close();
      try { initialized.getAlgorithm(); } catch (CryptoException e) { result |= 2; }
      section = 3;
      RandomData.OneShot random = RandomData.OneShot.open(RandomData.ALG_SECURE_RANDOM);
      random.close(); random.close();
      try { random.getAlgorithm(); } catch (CryptoException e) { result |= 4; }
      section = 4;
      Signature.OneShot signature = Signature.OneShot.open(
          MessageDigest.ALG_SHA_256, Signature.SIG_CIPHER_HMAC, Cipher.PAD_NULL);
      signature.close(); signature.close();
      try { signature.getAlgorithm(); } catch (CryptoException e) { result |= 8; }
      section = 5;
      Cipher.OneShot cipher = Cipher.OneShot.open(Cipher.CIPHER_AES_CBC, Cipher.PAD_NOPAD);
      cipher.close(); cipher.close();
      try { cipher.getAlgorithm(); } catch (CryptoException e) { result |= 0x10; }
      section = 0;
    } catch (RuntimeException e) {
      result |= (byte) (section << 5);
    }
    return result;
  }

  // SHA-256("abc") through the digest OneShots (a OneShot has no update():
  // the Java Card API makes it throw ILLEGAL_USE): 1 MessageDigest, 2 initialized,
  // so 3 when both match ba78...
  private static byte oneShotDigests() {
    byte[] abc = {0x61, 0x62, 0x63};
    byte[] out = new byte[32];
    byte result = 0;
    MessageDigest.OneShot digest = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
    digest.reset();
    if (digest.doFinal(abc, (short) 0, (short) 3, out, (short) 0) == 32
        && out[0] == (byte) 0xBA && out[1] == (byte) 0x78) result |= 1;
    digest.close();
    InitializedMessageDigest.OneShot initialized =
        InitializedMessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
    initialized.reset();
    if (initialized.doFinal(abc, (short) 0, (short) 3, out, (short) 0) == 32
        && out[0] == (byte) 0xBA && out[1] == (byte) 0x78) result |= 2;
    initialized.close();
    return result;
  }

  // RV-20261106-25: a producer clears the sensitive result before its arguments
  // are converted, so an earlier result is not assertable after a failed call.
  // 1 when the stale result is rejected (correct), 0 when it still matches.
  private static byte staleResultAfterFailedOneShot(byte[] buffer) {
    byte answer = 1;
    MessageDigest.OneShot digest = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    try {
      digest.doFinal(null, (short) 0, (short) 0, buffer, (short) 8);
    } catch (RuntimeException expected) { }
    try {
      SensitiveResult.assertEquals(end);
      answer = 0;
    } catch (SecurityException expected) { }
    digest.close();
    SensitiveResult.reset();
    return answer;
  }

  // RandomData.OneShot: bit 0 = a failed generateData(null, ...) leaves no
  // assertable earlier result (RV-20261106-25), bit 1 = nextBytes returns
  // offset + length, bit 2 = generateData and nextBytes fill the buffer.
  private static byte staleResultAfterFailedRandom(byte[] buffer) {
    byte result = 0;
    RandomData.OneShot random = RandomData.OneShot.open(RandomData.ALG_SECURE_RANDOM);
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    try {
      random.generateData(null, (short) 0, (short) 4);
    } catch (RuntimeException expected) { }
    try {
      SensitiveResult.assertEquals(end);
    } catch (SecurityException expected) { result |= 1; }
    SensitiveResult.reset();
    Util.arrayFillNonAtomic(buffer, (short) 0, (short) 16, (byte) 0);
    if (random.nextBytes(buffer, (short) 4, (short) 8) == 12) result |= 2;
    random.generateData(buffer, (short) 0, (short) 4);
    byte any = 0;
    for (short i = 0; i < 12; i++) any |= buffer[i];
    if (any != 0) result |= 4;
    random.close();
    return result;
  }

  // AES-128 ECB, zero key, one zero block -> 66E94BD4...: init and doFinal through
  // Cipher.OneShot. Bit 0 = ciphertext matches, bit 2 = the same through the 5-argument init (CBC,
  // zero IV), bit 1 = a failed doFinal leaves
  // no assertable earlier result (RV-20261106-25).
  private static byte oneShotCipher(byte[] buffer) {
    byte result = 0;
    AESKey key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_RESET,
        KeyBuilder.LENGTH_AES_128, false);
    Util.arrayFillNonAtomic(buffer, (short) 0, (short) 16, (byte) 0);
    key.setKey(buffer, (short) 0);
    Cipher.OneShot cipher = Cipher.OneShot.open(Cipher.CIPHER_AES_ECB,
        Cipher.PAD_NOPAD);
    cipher.init(key, Cipher.MODE_ENCRYPT);
    if (cipher.doFinal(buffer, (short) 0, (short) 16, buffer, (short) 32) == 16
        && buffer[32] == (byte) 0x66 && buffer[33] == (byte) 0xE9) result |= 1;
    Cipher.OneShot cbc = Cipher.OneShot.open(Cipher.CIPHER_AES_CBC, Cipher.PAD_NOPAD);
    cbc.init(key, Cipher.MODE_ENCRYPT, buffer, (short) 0, (short) 16);
    if (cbc.doFinal(buffer, (short) 0, (short) 16, buffer, (short) 48) == 16
        && buffer[48] == (byte) 0x66 && buffer[49] == (byte) 0xE9) result |= 4;
    cbc.close();
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    try {
      cipher.doFinal(null, (short) 0, (short) 16, buffer, (short) 32);
    } catch (RuntimeException expected) { }
    try {
      SensitiveResult.assertEquals(end);
    } catch (SecurityException expected) { result |= 2; }
    cipher.close();
    SensitiveResult.reset();
    return result;
  }

  // HMAC-SHA-256, 32 zero key bytes, message "abc" -> fd7adb15...: bit 0 = sign
  // matches, bit 1 = verify accepts it and rejects a changed message, bit 2 = a
  // failed sign leaves no assertable earlier result (RV-20261106-25).
  private static byte oneShotSignature(byte[] buffer) {
    byte result = 0;
    HMACKey key = (HMACKey) KeyBuilder.buildKey(KeyBuilder.TYPE_HMAC, (short) 256, false);
    key.setKey(new byte[32], (short) 0, (short) 32);
    buffer[0] = 0x61; buffer[1] = 0x62; buffer[2] = 0x63;
    Signature.OneShot signer = Signature.OneShot.open(
        MessageDigest.ALG_SHA_256, Signature.SIG_CIPHER_HMAC, Cipher.PAD_NULL);
    signer.init(key, Signature.MODE_SIGN);
    if (signer.sign(buffer, (short) 0, (short) 3, buffer, (short) 32) == 32
        && buffer[32] == (byte) 0xFD && buffer[33] == (byte) 0x7A) result |= 1;
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    try {
      signer.sign(null, (short) 0, (short) 3, buffer, (short) 64);
    } catch (RuntimeException expected) { }
    try {
      SensitiveResult.assertEquals(end);
    } catch (SecurityException expected) { result |= 4; }
    signer.close();
    SensitiveResult.reset();
    Signature.OneShot verifier = Signature.OneShot.open(
        MessageDigest.ALG_SHA_256, Signature.SIG_CIPHER_HMAC, Cipher.PAD_NULL);
    verifier.init(key, Signature.MODE_VERIFY);
    buffer[0] = 0x61; buffer[1] = 0x62; buffer[2] = 0x63;
    boolean accepted = verifier.verify(buffer, (short) 0, (short) 3, buffer, (short) 32, (short) 32);
    buffer[2] = 0x64;
    boolean rejected = !verifier.verify(buffer, (short) 0, (short) 3, buffer, (short) 32, (short) 32);
    if (accepted && rejected) result |= 2;
    verifier.close();
    return result;
  }

  static final class CustomPin extends OwnerPIN {
    private boolean flag;
    CustomPin() { super((byte) 3, (byte) 4); }
    protected boolean getValidatedFlag() { return flag; }
    protected void setValidatedFlag(boolean value) { flag = value; }
    void validate() { setValidatedFlag(true); }
  }

  // OwnerPIN getters, plain and OwnerPINx: bit 0 = fresh state (3 tries, not
  // validated), bit 1 = right PIN validates and keeps 3 tries, bit 2 = wrong PIN
  // drops to 2 and clears validation, bit 3 = getTryLimit() is 3 (OwnerPINx).
  private static byte ownerPinGetters(byte[] buffer) {
    CustomPin custom = new CustomPin();
    if (custom.isValidated()) return 0;
    custom.validate();
    if (!custom.isValidated()) return 0;
    byte result = 0;
    buffer[0] = 1; buffer[1] = 2; buffer[2] = 3; buffer[3] = 4;
    PIN pin = OwnerPINBuilder.buildOwnerPIN((byte) 3, (byte) 4, OwnerPINBuilder.OWNER_PIN_X);
    ((OwnerPINx) pin).update(buffer, (short) 0, (byte) 4);
    if (pin.getTriesRemaining() == 3 && !pin.isValidated()) result |= 1;
    if (pin.check(buffer, (short) 0, (byte) 4) && pin.isValidated()
        && pin.getTriesRemaining() == 3) result |= 2;
    buffer[3] = 5;
    if (!pin.check(buffer, (short) 0, (byte) 4) && !pin.isValidated()
        && pin.getTriesRemaining() == 2) result |= 4;
    if (((OwnerPINx) pin).getTryLimit() == 3) result |= 8;
    return result;
  }

  // SensitiveArrays (integrity-sensitive arrays are unsupported): bit 0 = not
  // supported, bit 1 = a plain array is not sensitive, bit 2 = assertIntegrity
  // throws SystemException, bit 3 = makeIntegritySensitiveArray throws
  // ILLEGAL_USE, bit 4 = clearArray throws SystemException, bit 5 = an earlier
  // sensitive result is not assertable after a failed isIntegritySensitive(null).
  private static byte sensitiveArrays(byte[] buffer) {
    byte result = 0;
    if (!SensitiveArrays.isIntegritySensitiveArraysSupported()) result |= 1;
    if (!SensitiveArrays.isIntegritySensitive(buffer)) result |= 2;
    try { SensitiveArrays.assertIntegrity(buffer); } catch (SystemException e) { result |= 4; }
    try {
      SensitiveArrays.makeIntegritySensitiveArray((byte) 1, (byte) 1, (short) 4);
    } catch (SystemException e) {
      if (e.getReason() == SystemException.ILLEGAL_USE) result |= 8;
    }
    try { SensitiveArrays.clearArray(buffer); } catch (SystemException e) { result |= 0x10; }
    short end = Util.setShort(buffer, (short) 0, (short) 0x1234);
    try { SensitiveArrays.isIntegritySensitive(null); } catch (RuntimeException expected) { }
    try {
      SensitiveResult.assertEquals(end);
    } catch (SecurityException expected) { result |= 0x20; }
    SensitiveResult.reset();
    return result;
  }

  // Applet defaults: bit 0 = the base getShareableInterfaceObject returns null,
  // bit 1 = register(buffer, 0, 3) fails with SystemException.ILLEGAL_VALUE
  // (the length check comes before any registration check).
  private byte appletDefaults(byte[] buffer) {
    byte result = 0;
    if (getShareableInterfaceObject(null, (byte) 0) == null) result |= 1;
    try {
      register(buffer, (short) 0, (byte) 3);
    } catch (SystemException e) {
      if (e.getReason() == SystemException.ILLEGAL_VALUE) result |= 2;
    }
    try {
      register(null, (short) 0, (byte) 3);
      return 0;
    } catch (SystemException e) {
      if (e.getReason() != SystemException.ILLEGAL_VALUE) return 0;
    }
    return result;
  }

  private static byte abortedReasonWrite(byte kind) {
    if (kind == 2) return (byte) new PINException((short) 0x1237).getReason();
    if (kind == 4) return (byte) (new SecurityException() != null ? 0x3C : 0);
    if (kind == 3) return (byte) new CryptoException((short) 0x1238).getReason();
    CardException card = new UserException((short) 0xFEDC);
    CardRuntimeException runtime = new ISOException((short) 0xFEDC);
    JCSystem.beginTransaction();
    if (kind == 0) card.setReason((short) 0x1234);
    else runtime.setReason((short) 0x1234);
    JCSystem.abortTransaction();
    return (byte) (kind == 0 ? card.getReason() : runtime.getReason());
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte kind = buffer[ISO7816.OFFSET_P1];
    byte result;
    switch (buffer[ISO7816.OFFSET_INS]) {
      case 0x01:
        RuntimeException thrown = create(kind);
        switch (buffer[ISO7816.OFFSET_P2]) {
          case 0:
            result = exact(kind, thrown);
            break;
          case 1:
            try {
              throw thrown;
            } catch (RuntimeException caught) {
              result = caught == thrown ? (byte) 2 : (byte) 0x20;
            }
            break;
          case 2:
            throw thrown;
          default:
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            return;
        }
        break;
      case 0x02:
        result = 1;
        break;
      case 0x03:
        result = abortedReasonWrite(kind);
        break;
      case 0x04:
        result = oneShotGetters();
        break;
      case 0x05:
        result = oneShotSignatureLength();
        break;
      case 0x06:
        result = sensitiveResults(buffer);
        break;
      case 0x07:
        result = arrayLogicSteps();
        break;
      case 0x08:
        result = oneShotClose();
        break;
      case 0x09:
        result = oneShotDigests();
        break;
      case 0x0A:
        result = staleResultAfterFailedOneShot(buffer);
        break;
      case 0x0B:
        result = staleResultAfterFailedRandom(buffer);
        break;
      case 0x0C:
        result = oneShotCipher(buffer);
        break;
      case 0x0D:
        result = oneShotSignature(buffer);
        break;
      case 0x0E:
        result = ownerPinGetters(buffer);
        break;
      case 0x0F:
        result = sensitiveArrays(buffer);
        break;
      case 0x10:
        result = appletDefaults(buffer);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        return;
    }
    buffer[0] = result;
    apdu.setOutgoingAndSend((short) 0, (short) 1);
  }
}
