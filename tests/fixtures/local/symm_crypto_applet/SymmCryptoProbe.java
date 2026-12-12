package symmtest;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;
import javacard.security.AESKey;
import javacard.security.DESKey;
import javacard.security.HMACKey;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.CryptoException;
import javacard.security.Checksum;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.KeyAgreement;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RandomData;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RSAPublicKey;
import javacard.security.Signature;
import javacard.security.SignatureMessageRecovery;
import javacardx.crypto.AEADCipher;
import javacardx.crypto.Cipher;

/** Test applet that exposes one deterministic cipher or MAC operation per APDU. */
public final class SymmCryptoProbe extends Applet implements ExtendedLength {
  private static Cipher retainedCipher;
  private static Cipher retainedCbcCipher;
  private static Key retainedCbcKey;
  private static Cipher resetCipher;
  private static Key resetCipherKey;
  private static Signature resetSignature;
  private static Signature resetVerifySignature;
  private static KeyPair resetSignaturePair;
  private static byte[] resetSignatureBytes;
  private static AESKey stagedAesKey;
  private static Key retainedAllocationKey;
  // DR-09-RSA-CRT: fixed-key timing of the CRT private operation.
  private static RSAPrivateCrtKey timingCrtKey;
  private static Cipher timingCrtCipher;
  private static MessageDigest retainedDigest;
  private static ECPrivateKey retainedEcdsaKey;
  // Wycheproof vectors: one built-in-curve pair per selector (0 = P-256,
  // 1 = P-384, 2 = P-521), generated once; its public key is the retained
  // verifier, and ECDH uses a transient private key with the copied domain.
  private static KeyPair[] vectorPairs;
  private static ECPrivateKey[] vectorPrivates;
  private static byte[] vectorBuffer;
  // AEAD keys (by length 16/24/32) and ciphers (by algorithm and factory) are
  // allocated once: per-call allocation exhausted persistent memory after
  // about 1,365 calls in one session.
  private static AESKey[] aeadKeys;
  private static AEADCipher[] aeadCiphers;
  private static byte[] zeroKey;
  private SymmCryptoProbe() { register(); }

  private static short vectorBits(byte selector) {
    return selector == 0 ? KeyBuilder.LENGTH_EC_FP_256 :
        selector == 1 ? KeyBuilder.LENGTH_EC_FP_384 : KeyBuilder.LENGTH_EC_FP_521;
  }

  private static KeyPair vectorPair(byte selector) {
    if (vectorPairs == null) {
      vectorPairs = new KeyPair[3];
      vectorPrivates = new ECPrivateKey[3];
      vectorBuffer = JCSystem.makeTransientByteArray((short)133,
          JCSystem.CLEAR_ON_DESELECT);
    }
    if (vectorPairs[selector] == null) {
      KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, vectorBits(selector));
      pair.genKeyPair();
      vectorPairs[selector] = pair;
      vectorPrivates[selector] = (ECPrivateKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT, vectorBits(selector), false);
    }
    return vectorPairs[selector];
  }

  // A transient private key on the selector's curve; the domain is copied on
  // every call because CLEAR_ON_DESELECT may have cleared it.
  private static ECPrivateKey vectorPrivate(byte selector) {
    ECKey domain = (ECKey)vectorPair(selector).getPublic();
    ECPrivateKey key = vectorPrivates[selector];
    byte[] buffer = vectorBuffer;
    key.setFieldFP(buffer, (short)0, domain.getField(buffer, (short)0));
    key.setA(buffer, (short)0, domain.getA(buffer, (short)0));
    key.setB(buffer, (short)0, domain.getB(buffer, (short)0));
    key.setG(buffer, (short)0, domain.getG(buffer, (short)0));
    key.setR(buffer, (short)0, domain.getR(buffer, (short)0));
    key.setK(domain.getK());
    return key;
  }

  public static void install(byte[] data, short offset, byte length) {
    new SymmCryptoProbe();
  }

  public void process(APDU apdu) throws ISOException {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    byte algorithm = buffer[ISO7816.OFFSET_P1];
    byte operation = buffer[ISO7816.OFFSET_P2];
    // Extended APDUs (Wycheproof RSA) may arrive in several receive chunks.
    short received = apdu.setIncomingAndReceive();
    short inputOffset = apdu.getOffsetCdata();
    short inputLength = apdu.getIncomingLength();
    byte[] input = new byte[inputLength];
    short filled = 0;
    while (received > 0) {
      Util.arrayCopyNonAtomic(buffer, inputOffset, input, filled, received);
      filled += received;
      received = apdu.receiveBytes(inputOffset);
    }
    byte[] output;
    short outputLength;
    byte instruction = buffer[ISO7816.OFFSET_INS];
    if (instruction == (byte)0x40) {
      output = new byte[2];
      outputLength = runCryptoResetSetup(algorithm, output);
    } else if (instruction == (byte)0x41) {
      output = new byte[80];
      outputLength = runCryptoResetUse(algorithm, output);
    } else if (instruction == (byte)0x1d) {
      output = new byte[(short)1];
      output[0] = stageTransientAes(algorithm, (byte)1);
      outputLength = (short)1;
    } else if (instruction == (byte)0x21) {
      output = new byte[(short)1];
      try {
        byte[] transientBuffer = JCSystem.makeTransientByteArray(
            (short)16, JCSystem.CLEAR_ON_DESELECT);
        output[0] = transientBuffer.length == 16 ? (byte)1 : (byte)0x7c;
      } catch (Exception exception) {
        output[0] = (byte)0x61;
      }
      outputLength = (short)1;
    } else if (instruction == (byte)0x22) {
      output = new byte[(short)1];
      try {
        KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,
            KeyBuilder.LENGTH_AES_128, false);
        output[0] = 1;
      } catch (CryptoException exception) {
        output[0] = (byte)(0x40 | exception.getReason());
      } catch (Exception exception) {
        output[0] = (byte)0x62;
      }
      outputLength = (short)1;
    } else if (instruction == (byte)0x1e) {
      output = new byte[(short)1];
      output[0] = stageTransientAes(algorithm, (byte)2);
      outputLength = (short)1;
    } else if (instruction == (byte)0x1f) {
      output = new byte[(short)1];
      output[0] = stageTransientAes(algorithm, (byte)3);
      outputLength = (short)1;
    } else if (instruction == (byte)0x20) {
      output = new byte[(short)1];
      output[0] = stageTransientAes(algorithm, (byte)4);
      outputLength = (short)1;
    } else if (instruction == (byte)0x1b) {
      output = new byte[(short)1];
      output[0] = initializeRetainedCipher(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x1c) {
      output = new byte[(short)1];
      output[0] = useRetainedCipherAfterClear(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x23) {
      output = new byte[(short)1];
      output[0] = runRsaComponentAllocation(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x2a) {
      output = new byte[(short)1];
      try {
        retainedDigest = MessageDigest.getInstance(algorithm, false);
        retainedDigest.update(input, (short)0, inputLength);
        output[0] = 1;
      } catch (Exception exception) {
        output[0] = (byte)0x62;
      }
      outputLength = (short)1;
    } else if (instruction == (byte)0x2b) {
      output = new byte[(short)64];
      outputLength = retainedDigest == null ? (short)0 :
          retainedDigest.doFinal(input, (short)0, inputLength, output, (short)0);
    } else if (instruction == (byte)0x2c) {
      output = new byte[(short)64];
      try {
        retainedDigest = MessageDigest.getInstance(algorithm, false);
        byte[] prefix = {(byte)0x61, (byte)0x62, (byte)0x63};
        retainedDigest.update(prefix, (short)0, (short)prefix.length);
        JCSystem.beginTransaction();
        retainedDigest.update(input, (short)0, inputLength);
        JCSystem.abortTransaction();
        outputLength = retainedDigest.doFinal(input, (short)0, (short)0,
                                               output, (short)0);
      } catch (Exception exception) {
        output[0] = (byte)0x62;
        outputLength = (short)1;
      }
    } else if (instruction == (byte)0x30) {
      output = new byte[1];
      output[0] = runRandom(algorithm, operation);
      outputLength = (short)1;
    } else if (instruction == (byte)0x2f) {
      output = new byte[(short)(inputLength + 16)];
      outputLength = runAead(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x2e) {
      output = new byte[8];
      outputLength = runChecksum(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x2d) {
      output = new byte[(short)32];
      outputLength = runIvLifecycle(algorithm, operation, input,
                                     inputLength, output);
    } else if (instruction == (byte)0x12) {
      output = new byte[(short)64];
      outputLength = runDigest(algorithm, input, inputLength, output);
    } else if (instruction == (byte)0x13) {
      output = new byte[(short)1];
      output[0] = runRsaKey(algorithm) ? (byte)1 : (byte)0;
      outputLength = (short)1;
    } else if (instruction == (byte)0x14) {
      output = new byte[(short)64];
      outputLength = runRsaCipher(algorithm, operation, input, output);
    } else if (instruction == (byte)0x15) {
      output = new byte[(short)128];
      outputLength = runRsaSignature(algorithm, operation, input, output);
    } else if (instruction == (byte)0x16) {
      output = new byte[(short)1];
      output[0] = runEcKey(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x17) {
      output = new byte[(short)80];
      outputLength = runEcdsa(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x18) {
      output = new byte[(short)133];
      byte options = inputLength > 0 ? input[0] : operation;
      outputLength = runKeyAgreement(algorithm, options, input, inputLength,
          output);
    } else if (instruction == (byte)0x19) {
      output = new byte[(short)1];
      output[0] = runEcKeyPair(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x1a) {
      output = new byte[(short)1];
      output[0] = runRsaKeyPair(algorithm, operation != 0);
      outputLength = (short)1;
    } else if (instruction == (byte)0x39) {
      output = new byte[(short)2];
      runSignatureLimit(algorithm, output);
      outputLength = (short)2;
    } else if (instruction == (byte)0x38) {
      output = new byte[(short)1];
      output[0] = runExistingKeyPair(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x31) {
      output = new byte[(short)1];
      output[0] = runEcKeyPairWithGenerator(input, inputLength);
      outputLength = (short)1;
    } else if (instruction == (byte)0x32) {
      output = new byte[(short)1];
      output[0] = probeFactory(algorithm);
      outputLength = (short)1;
    } else if (instruction == (byte)0x37) {
      // DR-09-RSA-CRT timing: P2 0..4 set P, Q, DP1, DQ1, PQ of one 2048-bit
      // CRT key from the data; P2 5 runs one raw private operation on a
      // fixed block and returns its first two bytes.
      if (timingCrtKey == null) {
        timingCrtKey = (RSAPrivateCrtKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_CRT_PRIVATE, KeyBuilder.LENGTH_RSA_2048, false);
        timingCrtCipher = Cipher.getInstance(Cipher.ALG_RSA_NOPAD, false);
      }
      output = new byte[(short)256];
      outputLength = (short)0;
      switch (operation) {
        case 0: timingCrtKey.setP(input, (short)0, inputLength); break;
        case 1: timingCrtKey.setQ(input, (short)0, inputLength); break;
        case 2: timingCrtKey.setDP1(input, (short)0, inputLength); break;
        case 3: timingCrtKey.setDQ1(input, (short)0, inputLength); break;
        case 4: timingCrtKey.setPQ(input, (short)0, inputLength); break;
        default:
          Util.arrayFillNonAtomic(output, (short)0, (short)256, (byte)0x5a);
          output[0] = 0; // below the modulus
          timingCrtCipher.init(timingCrtKey, Cipher.MODE_DECRYPT);
          timingCrtCipher.doFinal(output, (short)0, (short)256, output, (short)0);
          outputLength = (short)2;
      }
    } else if (instruction == (byte)0x36) {
      // Release the retained Wycheproof objects and every unreachable object
      // (earlier probe calls allocate keys per APDU) so later tests in the
      // same session keep their persistent memory.
      vectorPairs = null;
      vectorPrivates = null;
      vectorRsaKeys = null;
      vectorRsaKey = null;
      vectorRsa = null;
      vectorRsaPrivates = null;
      vectorRsaPrivate = null;
      vectorRsaCipher = null;
      vectorHmacKey = null;
      vectorHmac = null;
      vectorAesKeys = null;
      vectorCipher = null;
      if (JCSystem.isObjectDeletionSupported()) JCSystem.requestObjectDeletion();
      output = new byte[(short)1];
      output[0] = 1;
      outputLength = (short)1;
    } else if (instruction == (byte)0x35) {
      output = new byte[inputLength < (short)2 ? (short)2 : inputLength];
      outputLength = runVectorRsaVerify(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x34) {
      output = new byte[(short)64];
      outputLength = runVectorHmac(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x33) {
      output = new byte[(short)(inputLength + 16)];
      outputLength = runVectorCipher(algorithm, operation, input, inputLength, output);
    } else if (instruction == (byte)0x10) {
      output = (operation == 1 || operation == 5) && !isNoPadCipher(algorithm) &&
          !isIso9797M1(algorithm)
          ? new byte[(short)3] : new byte[(short)(inputLength + 32)];
      outputLength = runCipher(algorithm, operation, input, inputLength, output);
    } else {
      output = new byte[operation == 10 ? (short)48 : (short)32];
      outputLength = runMac(algorithm, operation, input, inputLength, output);
    }
    apdu.setOutgoing();
    apdu.setOutgoingLength(outputLength);
    apdu.sendBytesLong(output, (short)0, outputLength);
  }

  // RV-20261106-40: selector 0/1 AES/DES Cipher, 2/3 AES/DES MAC,
  // 4/5 ECDSA/RSA Signature. Setup retains initialized persistent-key objects
  // and partial input; the next APDU runs after a reset without another init.
  private static short runCryptoResetSetup(byte selector, byte[] output) {
    byte[] partial = {0x55};
    if (selector <= 3) {
      boolean aes = selector == 0 || selector == 2;
      short blockLength = (short)(aes ? 16 : 8);
      byte[] keyBytes = new byte[blockLength];
      byte[] iv = new byte[blockLength];
      for (short i = 0; i < blockLength; i++) {
        keyBytes[i] = (byte)(i + 1);
        iv[i] = (byte)(0x10 + i);
      }
      if (selector <= 1) {
        AESKey aesKey = null;
        DESKey desKey = null;
        if (aes) {
          aesKey = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
              KeyBuilder.LENGTH_AES_128, false);
          aesKey.setKey(keyBytes, (short)0);
          resetCipherKey = aesKey;
        } else {
          desKey = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES,
              KeyBuilder.LENGTH_DES, false);
          desKey.setKey(keyBytes, (short)0);
          resetCipherKey = desKey;
        }
        resetCipher = Cipher.getInstance(aes
            ? Cipher.ALG_AES_BLOCK_128_CBC_NOPAD : Cipher.ALG_DES_CBC_NOPAD, false);
        resetCipher.init(resetCipherKey, Cipher.MODE_ENCRYPT, iv, (short)0, blockLength);
        resetCipher.update(partial, (short)0, (short)1, output, (short)0);
      } else {
        if (aes) {
          AESKey key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
              KeyBuilder.LENGTH_AES_128, false);
          key.setKey(keyBytes, (short)0);
          resetCipherKey = key;
        } else {
          DESKey key = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES,
              KeyBuilder.LENGTH_DES, false);
          key.setKey(keyBytes, (short)0);
          resetCipherKey = key;
        }
        resetSignature = Signature.getInstance(aes
            ? Signature.ALG_AES_MAC_128_NOPAD : Signature.ALG_DES_MAC8_NOPAD, false);
        resetSignature.init(resetCipherKey, Signature.MODE_SIGN, iv, (short)0, blockLength);
        resetSignature.update(partial, (short)0, (short)1);
      }
    } else {
      resetSignaturePair = new KeyPair(selector == 4 ? KeyPair.ALG_EC_FP : KeyPair.ALG_RSA,
          selector == 4 ? KeyBuilder.LENGTH_EC_FP_256 : KeyBuilder.LENGTH_RSA_512);
      resetSignaturePair.genKeyPair();
      resetSignature = Signature.getInstance(selector == 4
          ? Signature.ALG_ECDSA_SHA_256 : Signature.ALG_RSA_SHA_256_PKCS1, false);
      resetVerifySignature = Signature.getInstance(selector == 4
          ? Signature.ALG_ECDSA_SHA_256 : Signature.ALG_RSA_SHA_256_PKCS1, false);
      resetSignature.init(resetSignaturePair.getPrivate(), Signature.MODE_SIGN);
      resetVerifySignature.init(resetSignaturePair.getPublic(), Signature.MODE_VERIFY);
      resetSignature.update(partial, (short)0, (short)1);
      resetVerifySignature.update(partial, (short)0, (short)1);
      resetSignatureBytes = new byte[resetSignature.getLength()];
    }
    short length = selector <= 1 ? (short)1 : resetSignature.getLength();
    output[0] = (byte)(length >> 8);
    output[1] = (byte)length;
    return 2;
  }

  private static short runCryptoResetUse(byte selector, byte[] output) {
    if (selector <= 3) {
      short blockLength = (short)(selector == 0 || selector == 2 ? 16 : 8);
      byte[] message = new byte[blockLength];
      for (short i = 0; i < blockLength; i++) message[i] = (byte)i;
      if (selector <= 1) {
        return resetCipher.doFinal(message, (short)0, blockLength, output, (short)0);
      }
      short length = resetSignature.getLength();
      short written = resetSignature.sign(message, (short)0, blockLength, output, (short)0);
      if (written != length) ISOException.throwIt(ISO7816.SW_UNKNOWN);
      return written;
    }
    byte[] message = {0x61, 0x62, 0x63};
    short length = resetSignature.getLength();
    short written = resetSignature.sign(message, (short)0, (short)message.length,
        resetSignatureBytes, (short)0);
    output[0] = written > 0 && written <= length && resetVerifySignature.verify(
        message, (short)0, (short)message.length, resetSignatureBytes, (short)0,
        written) ? (byte)1 : (byte)0;
    return 1;
  }

  /**
   * DR-09-KAT: 1 if the selected factory (and, for 10, key generation)
   * succeeds, 0x40 | reason on CryptoException, 0x60 on another exception.
   */
  private static byte probeFactory(byte selector) {
    try {
      switch (selector) {
      case 0: Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false); break;
      case 1: Signature.getInstance(Signature.ALG_AES_MAC_128_NOPAD, false); break;
      case 2: MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false); break;
      case 3: Signature.getInstance(Signature.ALG_HMAC_SHA_256, false); break;
      case 4: RandomData.getInstance(RandomData.ALG_SECURE_RANDOM); break;
      case 5: Cipher.getInstance(Cipher.ALG_RSA_PKCS1, false); break;
      case 6: Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false); break;
      case 7: KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false); break;
      case 8: Signature.getInstance(Signature.ALG_RSA_SHA_256_PKCS1, false); break;
      case 9: Cipher.getInstance(Cipher.ALG_DES_CBC_NOPAD, false); break;
      case 10:
        new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256).genKeyPair();
        break;
      default: return (byte)0x7f;
      }
      return 1;
    } catch (CryptoException exception) {
      return (byte)(0x40 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x60;
    }
  }

  private static byte stageTransientAes(byte selector, byte stage) {
    try {
      if (selector != 0) return (byte)0x7e;
      if (stage == 1) {
        stagedAesKey = (AESKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,
            KeyBuilder.LENGTH_AES_128, false);
      } else if (stage == 2) {
        if (stagedAesKey == null) return (byte)0x7d;
        stagedAesKey.setKey(new byte[16], (short)0);
      } else if (stage == 3) {
        if (stagedAesKey == null) return (byte)0x7d;
        retainedCipher = Cipher.getInstance(
            Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
      } else {
        if (stagedAesKey == null || retainedCipher == null) return (byte)0x7d;
        retainedCipher.init(stagedAesKey, Cipher.MODE_ENCRYPT);
      }
      return 1;
    } catch (CryptoException exception) {
      return (byte)(0x40 | exception.getReason());
    } catch (Exception exception) {
      return (byte)(0x60 | stage);
    }
  }

  private static byte initializeRetainedCipher(byte selector) {
    byte stage = 1;
    try {
      if (selector == 0) {
        AESKey key = (AESKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,
            KeyBuilder.LENGTH_AES_128, false);
        key.setKey(new byte[16], (short)0);
        retainedCipher = Cipher.getInstance(
            Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        retainedCipher.init(key, Cipher.MODE_ENCRYPT);
      } else {
        RSAPrivateKey key = (RSAPrivateKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_PRIVATE_TRANSIENT_DESELECT,
            KeyBuilder.LENGTH_RSA_512, false);
        stage = 2;
        byte[] modulus = new byte[64];
        modulus[0] = (byte)0x80;
        modulus[63] = 1;
        key.setModulus(modulus, (short)0, (short)modulus.length);
        stage = 3;
        key.setExponent(new byte[] {1}, (short)0, (short)1);
        stage = 4;
        retainedCipher = Cipher.getInstance(Cipher.ALG_RSA_NOPAD, false);
        stage = 5;
        retainedCipher.init(key, Cipher.MODE_DECRYPT);
      }
      return 1;
    } catch (CryptoException exception) {
      return (byte)(0x40 | exception.getReason());
    } catch (NullPointerException exception) {
      return (byte)0x71;
    } catch (ArrayIndexOutOfBoundsException exception) {
      return (byte)0x72;
    } catch (SecurityException exception) {
      return (byte)0x73;
    } catch (RuntimeException exception) {
      return (byte)0x74;
    } catch (Exception exception) {
      return (byte)(0x60 | stage);
    }
  }

  private static byte useRetainedCipherAfterClear(byte selector) {
    if (retainedCipher == null) return (byte)0x7e;
    try {
      byte[] input = selector == 0 ? new byte[16] : new byte[64];
      byte[] output = new byte[64];
      retainedCipher.doFinal(input, (short)0, (short)input.length,
          output, (short)0);
      return (byte)0x7f;
    } catch (CryptoException exception) {
      return exception.getReason() == CryptoException.UNINITIALIZED_KEY ||
          exception.getReason() == CryptoException.INVALID_INIT
          ? (byte)1 : (byte)(0x40 | exception.getReason());
    }
  }

  private static byte runRsaComponentAllocation(byte selector) {
    try {
      if (selector == 0) {
        RSAPublicKey key = (RSAPublicKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_PUBLIC, KeyBuilder.LENGTH_RSA_512, false);
        key.clearKey();
        byte[] value = new byte[64];
        value[0] = (byte)0x80;
        key.setModulus(value, (short)0, (short)value.length);
        key.setExponent(new byte[] {1}, (short)0, (short)1);
        retainedAllocationKey = key;
        return key.isInitialized() && key.getModulus(value, (short)0) == 64
            ? (byte)1 : (byte)0x21;
      }
      if (selector == 1) {
        RSAPrivateKey key = (RSAPrivateKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_PRIVATE, KeyBuilder.LENGTH_RSA_512, false);
        key.clearKey();
        byte[] value = new byte[64];
        value[0] = (byte)0x80;
        key.setModulus(value, (short)0, (short)value.length);
        key.setExponent(new byte[] {1}, (short)0, (short)1);
        retainedAllocationKey = key;
        return key.isInitialized() && key.getModulus(value, (short)0) == 64
            ? (byte)1 : (byte)0x22;
      }
      if (selector == 2) {
        RSAPrivateCrtKey key = (RSAPrivateCrtKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_CRT_PRIVATE, KeyBuilder.LENGTH_RSA_512, false);
        key.clearKey();
        byte[] value = new byte[32];
        value[0] = 1;
        key.setP(value, (short)0, (short)value.length);
        key.setQ(value, (short)0, (short)value.length);
        key.setDP1(value, (short)0, (short)value.length);
        key.setDQ1(value, (short)0, (short)value.length);
        key.setPQ(value, (short)0, (short)value.length);
        retainedAllocationKey = key;
        return key.isInitialized() && key.getPQ(value, (short)0) == 32
            ? (byte)1 : (byte)0x23;
      }
      return (byte)0xff;
    } catch (CryptoException exception) {
      return (byte)(0x40 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x3f;
    }
  }

  private static byte runEcKey(byte selector) {
    short length = selector == 0 ? KeyBuilder.LENGTH_EC_FP_256 :
        KeyBuilder.LENGTH_EC_FP_521;
    if (selector == 3) length = KeyBuilder.LENGTH_EC_FP_112;
    byte type = selector == 1 ? KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_RESET :
        selector == 2 ? KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT :
        KeyBuilder.TYPE_EC_FP_PRIVATE;
    ECPrivateKey key = (ECPrivateKey)KeyBuilder.buildKey(type, length, false);
    if (key.isInitialized()) return (byte)10;
    short bytes = (short)((length + 7) / 8);
    byte[] field = new byte[bytes];
    byte[] a = new byte[bytes];
    byte[] b = new byte[bytes];
    byte[] generator = new byte[(short)(1 + 2 * bytes)];
    byte[] order = new byte[bytes];
    byte[] scalar = new byte[bytes];
    for (short i = 0; i < bytes; i++) {
      field[i] = (byte)(0x11 + i);
      a[i] = (byte)(0x22 + i);
      b[i] = (byte)(0x33 + i);
      order[i] = (byte)(0x44 + i);
      scalar[i] = (byte)(0x55 + i);
    }
    generator[0] = 4;
    for (short i = 1; i < generator.length; i++) generator[i] = (byte)(0x66 + i);
    key.setFieldFP(field, (short)0, bytes);
    key.setA(a, (short)0, bytes);
    key.setB(b, (short)0, bytes);
    key.setG(generator, (short)0, (short)generator.length);
    key.setR(order, (short)0, bytes);
    key.setK((short)1);
    key.setS(scalar, (short)0, bytes);
    if (!key.isInitialized() || key.getK() != 1) return (byte)20;
    byte[] result = new byte[(short)133];
    if (key.getField(result, (short)0) != bytes || !equal(field, result, bytes)) return (byte)31;
    if (key.getA(result, (short)0) != bytes || !equal(a, result, bytes)) return (byte)32;
    if (key.getB(result, (short)0) != bytes || !equal(b, result, bytes)) return (byte)33;
    if (key.getG(result, (short)0) != generator.length ||
        !equal(generator, result, (short)generator.length)) return (byte)34;
    if (key.getR(result, (short)0) != bytes || !equal(order, result, bytes)) return (byte)35;
    if (key.getS(result, (short)0) != bytes || !equal(scalar, result, bytes)) return (byte)36;
    ECPrivateKey copy = (ECPrivateKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_EC_FP_PRIVATE, length, false);
    copy.copyDomainParametersFrom(key);
    boolean copied = copy.getK() == 1 && copy.getField(result, (short)0) == bytes &&
        equal(field, result, bytes) && copy.getG(result, (short)0) == generator.length &&
        equal(generator, result, (short)generator.length) && !copy.isInitialized();
    key.clearKey();
    if (!copied) return (byte)40;
    if (key.isInitialized()) return (byte)41;
    return 1;
  }

  private static short runEcdsa(byte algorithm, byte operation, byte[] message,
                                short messageLength, byte[] output) {
    Signature signature = Signature.getInstance(algorithm, false);
    if (operation == 4) {
      output[0] = retainedEcdsaKey.isInitialized() ? (byte)1 : (byte)0;
      try {
        signature.init(retainedEcdsaKey, Signature.MODE_SIGN);
        output[1] = 0;
      } catch (CryptoException exception) {
        output[1] = (byte)exception.getReason();
      }
      return 2;
    }
    // Wycheproof: operation 13 sets the retained verifier W (input is the
    // curve selector then W); operation 14 verifies with it (selector,
    // message length, message, DER signature).
    if (operation == 13 || operation == 14) {
      ECPublicKey retained = (ECPublicKey)vectorPair(message[0]).getPublic();
      try {
        if (operation == 13) {
          retained.setW(message, (short)1, (short)(messageLength - 1));
          output[0] = 1;
          return 1;
        }
        short length = (short)(message[1] & 0xff);
        signature.init(retained, Signature.MODE_VERIFY);
        output[0] = signature.verify(message, (short)2, length, message,
            (short)(2 + length), (short)(messageLength - 2 - length))
            ? (byte)1 : (byte)0;
      } catch (CryptoException exception) {
        output[0] = (byte)(0x10 | exception.getReason());
      }
      return 1;
    }
    byte[] p = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff};
    byte[] a = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xfc};
    byte[] b = {(byte)0x5a,(byte)0xc6,0x35,(byte)0xd8,(byte)0xaa,0x3a,(byte)0x93,(byte)0xe7,(byte)0xb3,(byte)0xeb,(byte)0xbd,0x55,0x76,(byte)0x98,(byte)0x86,(byte)0xbc,0x65,0x1d,0x06,(byte)0xb0,(byte)0xcc,0x53,(byte)0xb0,(byte)0xf6,0x3b,(byte)0xce,0x3c,0x3e,0x27,(byte)0xd2,0x60,0x4b};
    byte[] g = {4,0x6b,0x17,(byte)0xd1,(byte)0xf2,(byte)0xe1,0x2c,0x42,0x47,(byte)0xf8,(byte)0xbc,(byte)0xe6,(byte)0xe5,0x63,(byte)0xa4,0x40,(byte)0xf2,0x77,0x03,0x7d,(byte)0x81,0x2d,(byte)0xeb,0x33,(byte)0xa0,(byte)0xf4,(byte)0xa1,0x39,0x45,(byte)0xd8,(byte)0x98,(byte)0xc2,(byte)0x96,0x4f,(byte)0xe3,0x42,(byte)0xe2,(byte)0xfe,0x1a,0x7f,(byte)0x9b,(byte)0x8e,(byte)0xe7,(byte)0xeb,0x4a,0x7c,0x0f,(byte)0x9e,0x16,0x2b,(byte)0xce,0x33,0x57,0x6b,0x31,0x5e,(byte)0xce,(byte)0xcb,(byte)0xb6,0x40,0x68,0x37,(byte)0xbf,0x51,(byte)0xf5};
    byte[] n = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xbc,(byte)0xe6,(byte)0xfa,(byte)0xad,(byte)0xa7,0x17,(byte)0x9e,(byte)0x84,(byte)0xf3,(byte)0xb9,(byte)0xca,(byte)0xc2,(byte)0xfc,0x63,0x25,0x51};
    // Operation 9 verifies a host signature: input is message length,
    // message, then the DER signature; the public key is the generator.
    // Operations 10 and 11 do the same on built-in P-384 and P-521.
    // Operation 12 (Wycheproof) prefixes the input with the 65-byte P-256 W.
    if (operation == 9 || operation == 10 || operation == 11 || operation == 12) {
      ECPublicKey verifier;
      short base = operation == 12 ? (short)65 : (short)0;
      if (operation == 12) {
        verifier = (ECPublicKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
        setEcDomain(verifier, p, a, b, g, n, true);
        try {
          verifier.setW(message, (short)0, base);
        } catch (CryptoException exception) {
          output[0] = (byte)(0x10 | exception.getReason());
          return 1;
        }
      } else if (operation == 9) {
        verifier = (ECPublicKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
        setEcDomain(verifier, p, a, b, g, n, true);
        verifier.setW(g, (short)0, (short)g.length);
      } else {
        KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, operation == 10 ?
            KeyBuilder.LENGTH_EC_FP_384 : KeyBuilder.LENGTH_EC_FP_521);
        pair.genKeyPair();
        verifier = (ECPublicKey)pair.getPublic();
        byte[] generator = new byte[(short)133];
        short generatorLength = verifier.getG(generator, (short)0);
        verifier.setW(generator, (short)0, generatorLength);
      }
      short length = (short)(message[base] & 0xff);
      try {
        signature.init(verifier, Signature.MODE_VERIFY);
        output[0] = signature.verify(message, (short)(base + 1), length, message,
            (short)(base + 1 + length), (short)(messageLength - base - 1 - length))
            ? (byte)1 : (byte)0;
      } catch (CryptoException exception) {
        output[0] = (byte)(0x10 | exception.getReason());
      }
      return 1;
    }
    // Operations 1 through 3 export a signature for the three key lifetimes.
    // Operation 5 reloads the same key object with a different scalar.
    // Operations 6 through 8 exercise omitted and inconsistent cofactors.
    byte[] scalar = {operation == 5 ? (byte)2 : (byte)1};
    byte type = operation == 2 ? KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_RESET :
        operation == 3 ? KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT :
        KeyBuilder.TYPE_EC_FP_PRIVATE;
    ECPrivateKey privateKey = operation == 5 ? retainedEcdsaKey :
        (ECPrivateKey)KeyBuilder.buildKey(type, KeyBuilder.LENGTH_EC_FP_256, false);
    setEcDomain(privateKey, p, a, b, g, n, operation != 6);
    privateKey.setS(scalar, (short)0, (short)scalar.length);
    if (operation == 6 && !privateKey.isInitialized()) {
      output[0] = 3;
      return 1;
    }
    if (operation == 7) privateKey.setK((short)2);
    try {
      signature.init(privateKey, Signature.MODE_SIGN);
    } catch (CryptoException exception) {
      if (operation != 7) throw exception;
      output[0] = 0x11;
      output[1] = (byte)exception.getReason();
      return 2;
    }
    short signedLength = signature.sign(message, (short)0, messageLength,
        output, (short)0);
    if (operation > 0 && operation <= 5) {
      retainedEcdsaKey = privateKey;
      return signedLength;
    }
    ECPublicKey publicKey = (ECPublicKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
    setEcDomain(publicKey, p, a, b, g, n, operation != 6);
    publicKey.setW(g, (short)0, (short)g.length);
    if (operation == 6 && !publicKey.isInitialized()) {
      output[0] = 4;
      return 1;
    }
    if (operation == 8) publicKey.setK((short)2);
    try {
      signature.init(publicKey, Signature.MODE_VERIFY);
    } catch (CryptoException exception) {
      if (operation != 8) throw exception;
      output[0] = 0x12;
      output[1] = (byte)exception.getReason();
      return 2;
    }
    output[0] = signature.verify(message, (short)0, messageLength, output,
        (short)0, signedLength) ? (byte)1 : (byte)2;
    return 1;
  }

  private static void setEcDomain(ECKey key, byte[] p, byte[] a,
      byte[] b, byte[] g, byte[] n, boolean initializeCofactor) {
    key.setFieldFP(p, (short)0, (short)p.length);
    key.setA(a, (short)0, (short)a.length);
    key.setB(b, (short)0, (short)b.length);
    key.setG(g, (short)0, (short)g.length);
    key.setR(n, (short)0, (short)n.length);
    if (initializeCofactor) key.setK((short)1);
  }

  // Bytes after the options byte, when present, replace the peer point
  // (generator by default), for invalid-point vectors.
  private static short runKeyAgreement(byte algorithm, byte options,
                                       byte[] input, short inputLength,
                                       byte[] output) {
    if (options == 9) {
      // Wycheproof: input is 9, the curve selector, the scalar at the
      // curve's byte length, then the peer point.
      byte selector = input[1];
      short scalarLength = (short)((vectorBits(selector) + 7) / 8);
      try {
        ECPrivateKey key = vectorPrivate(selector);
        key.setS(input, (short)2, scalarLength);
        KeyAgreement vectorAgreement = KeyAgreement.getInstance(algorithm, false);
        vectorAgreement.init(key);
        return vectorAgreement.generateSecret(input, (short)(2 + scalarLength),
            (short)(inputLength - 2 - scalarLength), output, (short)0);
      } catch (CryptoException exception) {
        output[0] = (byte)exception.getReason();
        return (short)1;
      }
    }
    if (options == 6 || options == 7) {
      // Built-in P-384 (6) or P-521 (7) domain with S=1, so the secret of a
      // valid peer is its x coordinate. Any CryptoException reports its reason.
      KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, options == 6 ?
          KeyBuilder.LENGTH_EC_FP_384 : KeyBuilder.LENGTH_EC_FP_521);
      pair.genKeyPair();
      ECPrivateKey key = (ECPrivateKey)pair.getPrivate();
      byte[] one = {1};
      key.setS(one, (short)0, (short)1);
      try {
        KeyAgreement curveAgreement = KeyAgreement.getInstance(algorithm, false);
        curveAgreement.init(key);
        return curveAgreement.generateSecret(input, (short)1,
            (short)(inputLength - 1), output, (short)0);
      } catch (CryptoException exception) {
        output[0] = (byte)exception.getReason();
        return (short)1;
      }
    }
    byte[] p = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff};
    byte[] a = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xfc};
    byte[] b = {(byte)0x5a,(byte)0xc6,0x35,(byte)0xd8,(byte)0xaa,0x3a,(byte)0x93,(byte)0xe7,(byte)0xb3,(byte)0xeb,(byte)0xbd,0x55,0x76,(byte)0x98,(byte)0x86,(byte)0xbc,0x65,0x1d,0x06,(byte)0xb0,(byte)0xcc,0x53,(byte)0xb0,(byte)0xf6,0x3b,(byte)0xce,0x3c,0x3e,0x27,(byte)0xd2,0x60,0x4b};
    byte[] g = {4,0x6b,0x17,(byte)0xd1,(byte)0xf2,(byte)0xe1,0x2c,0x42,0x47,(byte)0xf8,(byte)0xbc,(byte)0xe6,(byte)0xe5,0x63,(byte)0xa4,0x40,(byte)0xf2,0x77,0x03,0x7d,(byte)0x81,0x2d,(byte)0xeb,0x33,(byte)0xa0,(byte)0xf4,(byte)0xa1,0x39,0x45,(byte)0xd8,(byte)0x98,(byte)0xc2,(byte)0x96,0x4f,(byte)0xe3,0x42,(byte)0xe2,(byte)0xfe,0x1a,0x7f,(byte)0x9b,(byte)0x8e,(byte)0xe7,(byte)0xeb,0x4a,0x7c,0x0f,(byte)0x9e,0x16,0x2b,(byte)0xce,0x33,0x57,0x6b,0x31,0x5e,(byte)0xce,(byte)0xcb,(byte)0xb6,0x40,0x68,0x37,(byte)0xbf,0x51,(byte)0xf5};
    byte[] n = {(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,0,0,0,0,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xbc,(byte)0xe6,(byte)0xfa,(byte)0xad,(byte)0xa7,0x17,(byte)0x9e,(byte)0x84,(byte)0xf3,(byte)0xb9,(byte)0xca,(byte)0xc2,(byte)0xfc,0x63,0x25,0x51};
    ECPrivateKey privateKey = (ECPrivateKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_256, false);
    // Options 0 and 5 start with K=1. Options 1 through 4 exercise omission
    // or an explicit setter value. Option 5 changes K after initialization.
    setEcDomain(privateKey, p, a, b, g, n, options == 0 || options == 5 || options == 8);
    if (options == 8) {
      // Wycheproof: input is 8, the 32-byte scalar, then the peer point.
      try {
        privateKey.setS(input, (short)1, (short)32);
        KeyAgreement vectorAgreement = KeyAgreement.getInstance(algorithm, false);
        vectorAgreement.init(privateKey);
        return vectorAgreement.generateSecret(input, (short)33,
            (short)(inputLength - 33), output, (short)0);
      } catch (CryptoException exception) {
        output[0] = (byte)exception.getReason();
        return (short)1;
      }
    }
    byte[] scalar = {1};
    privateKey.setS(scalar, (short)0, (short)1);
    if (options == 3 || options == 4) {
      try {
        privateKey.setK(options == 3 ? (short)0 : (short)-1);
        output[0] = 0;
      } catch (CryptoException exception) {
        output[0] = (byte)exception.getReason();
      }
      return 1;
    }
    if (options == 2) privateKey.setK((short)2);
    KeyAgreement agreement = KeyAgreement.getInstance(algorithm, false);
    try {
      agreement.init(privateKey);
      if (options == 5) privateKey.setK((short)2);
      if (inputLength > 1)
        return agreement.generateSecret(input, (short)1,
            (short)(inputLength - 1), output, (short)0);
      return agreement.generateSecret(g, (short)0, (short)g.length, output,
          (short)0);
    } catch (CryptoException exception) {
      if (options != 0) {
        output[0] = (byte)exception.getReason();
        return (short)1;
      }
      throw exception;
    }
  }

  private static byte runEcKeyPair(byte selector) {
    short size;
    switch (selector) {
    case 0: size = KeyBuilder.LENGTH_EC_FP_192; break;
    case 1: size = KeyBuilder.LENGTH_EC_FP_224; break;
    case 2: size = KeyBuilder.LENGTH_EC_FP_256; break;
    case 3: size = KeyBuilder.LENGTH_EC_FP_384; break;
    case 4: size = KeyBuilder.LENGTH_EC_FP_521; break;
    case 5: size = KeyBuilder.LENGTH_EC_FP_128; break;
    case 6: size = KeyBuilder.LENGTH_EC_FP_160; break;
    default: return (byte)0xff;
    }
    KeyPair pair;
    try {
      pair = new KeyPair(KeyPair.ALG_EC_FP, size);
    } catch (CryptoException exception) {
      return (byte)(0x10 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x1f;
    }
    try {
      pair.genKeyPair();
    } catch (CryptoException exception) {
      return (byte)(0x20 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x2f;
    }
    ECPrivateKey privateKey;
    ECPublicKey publicKey;
    try {
      privateKey = (ECPrivateKey)pair.getPrivate();
      publicKey = (ECPublicKey)pair.getPublic();
      if (!privateKey.isInitialized() || !publicKey.isInitialized()) return (byte)0x30;
    } catch (CryptoException exception) {
      return (byte)(0x30 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x3f;
    }
    try {
      byte[] message = {(byte)0x4a,(byte)0x43,(byte)0x56,(byte)0x4d};
      Signature signature = Signature.getInstance(Signature.ALG_ECDSA_SHA_256,
          false);
      try {
        signature.init(privateKey, Signature.MODE_SIGN);
      } catch (CryptoException exception) {
        return (byte)(0x50 | exception.getReason());
      }
      byte[] signed = new byte[(short)160];
      short signedLength;
      try {
        signedLength = signature.sign(message, (short)0, (short)message.length,
            signed, (short)0);
      } catch (CryptoException exception) {
        return (byte)(0x60 | exception.getReason());
      }
      try {
        signature.init(publicKey, Signature.MODE_VERIFY);
      } catch (CryptoException exception) {
        return (byte)(0x70 | exception.getReason());
      }
      try {
        return signature.verify(message, (short)0, (short)message.length, signed,
            (short)0, signedLength) ? (byte)1 : (byte)0;
      } catch (CryptoException exception) {
        return (byte)(0x80 | exception.getReason());
      }
    } catch (CryptoException exception) {
      return (byte)(0x40 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x4f;
    }
  }

  private static byte runEcKeyPairWithGenerator(byte[] generator, short length) {
    KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
    ECPublicKey publicKey = (ECPublicKey)pair.getPublic();
    ECPrivateKey privateKey = (ECPrivateKey)pair.getPrivate();
    publicKey.setG(generator, (short)0, length);
    try {
      pair.genKeyPair();
    } catch (CryptoException exception) {
      return (byte)(0x10 | exception.getReason());
    }
    byte[] actual = new byte[(short)65];
    if (publicKey.getG(actual, (short)0) != length ||
        Util.arrayCompare(generator, (short)0, actual, (short)0, length) != 0 ||
        privateKey.getG(actual, (short)0) != length ||
        Util.arrayCompare(generator, (short)0, actual, (short)0, length) != 0)
      return (byte)0x20;
    // Reuse the scalar with the default domain and independently compute sG.
    KeyPair reference = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
    reference.genKeyPair();
    ECPrivateKey referenceKey = (ECPrivateKey)reference.getPrivate();
    short scalarLength = privateKey.getS(actual, (short)0);
    referenceKey.setS(actual, (short)0, scalarLength);
    KeyAgreement agreement = KeyAgreement.getInstance((byte)6, false);
    agreement.init(referenceKey);
    short pointLength = agreement.generateSecret(generator, (short)0, length,
        actual, (short)0);
    byte[] publicPoint = new byte[(short)65];
    return (byte)(publicKey.getW(publicPoint, (short)0) == pointLength &&
        Util.arrayCompare(actual, (short)0, publicPoint, (short)0, pointLength) == 0
        ? 1 : 0x21);
  }

  // RV-20261106-58: KeyPair(PublicKey, PrivateKey). Selectors 0-2 pair
  // inconsistent keys (sizes, then families) and expect ILLEGAL_VALUE (0x11).
  // 3 wraps an already generated EC pair, which must stay usable before and
  // after genKeyPair; 4 pairs a persistent public key with a CLEAR_ON_RESET
  // private key. Both return 1 on success.
  private static byte runExistingKeyPair(byte selector) {
    try {
      if (selector <= 2) {
        Key first;
        Key second;
        if (selector == 0) {
          first = KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC,
              KeyBuilder.LENGTH_EC_FP_256, false);
          second = KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,
              KeyBuilder.LENGTH_EC_FP_384, false);
        } else if (selector == 1) {
          first = KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PUBLIC,
              KeyBuilder.LENGTH_RSA_1024, false);
          second = KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PRIVATE,
              KeyBuilder.LENGTH_RSA_512, false);
        } else {
          first = KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PUBLIC,
              KeyBuilder.LENGTH_RSA_512, false);
          second = KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE,
              KeyBuilder.LENGTH_EC_FP_256, false);
        }
        new KeyPair((PublicKey)first, (PrivateKey)second);
        return (byte)0x20;
      }
      if (selector >= 5) return runKeyPairParameters(selector);
      ECPublicKey publicKey;
      ECPrivateKey privateKey;
      if (selector == 3) {
        KeyPair reference = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
        reference.genKeyPair();
        publicKey = (ECPublicKey)reference.getPublic();
        privateKey = (ECPrivateKey)reference.getPrivate();
      } else if (selector == 4) {
        publicKey = (ECPublicKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC,
            KeyBuilder.LENGTH_EC_FP_256, false);
        privateKey = (ECPrivateKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_RESET,
            KeyBuilder.LENGTH_EC_FP_256, false);
      } else {
        return (byte)0xff;
      }
      KeyPair pair = new KeyPair(publicKey, privateKey);
      if (pair.getPublic() != publicKey || pair.getPrivate() != privateKey)
        return (byte)0x21;
      byte[] before = new byte[(short)65];
      if (selector == 3) {
        if (!publicKey.isInitialized() || !privateKey.isInitialized() ||
            !ecdsaRoundTrip(privateKey, publicKey)) return (byte)0x22;
        publicKey.getW(before, (short)0);
      }
      pair.genKeyPair();
      if (!publicKey.isInitialized() || !privateKey.isInitialized())
        return (byte)0x23;
      byte[] after = new byte[(short)65];
      publicKey.getW(after, (short)0);
      if (selector == 3 &&
          Util.arrayCompare(before, (short)0, after, (short)0, (short)65) == 0)
        return (byte)0x24;
      return ecdsaRoundTrip(privateKey, publicKey) ? (byte)1 : (byte)0x25;
    } catch (CryptoException exception) {
      return (byte)(0x10 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x1f;
    }
  }

  // RV-20261106-38: preset key-pair parameters. 5/6 preset an even and a
  // too-small RSA exponent, 7 an EC domain coefficient that differs from the
  // supported curve: each expects ILLEGAL_VALUE (0x11). 8 presets the curve's
  // own coefficient A, which must be honored and read back from both keys.
  // 9 generates twice: new key material, same domain and default exponent.
  private static byte runKeyPairParameters(byte selector) {
    if (selector == 5 || selector == 6) {
      KeyPair pair = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_512);
      byte[] exponent = {(byte)(selector == 5 ? 4 : 1)};
      ((RSAPublicKey)pair.getPublic()).setExponent(exponent, (short)0, (short)1);
      pair.genKeyPair();
      return (byte)0x30;
    }
    byte[] field = new byte[(short)65];
    byte[] other = new byte[(short)65];
    if (selector == 7 || selector == 8) {
      KeyPair reference = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
      reference.genKeyPair();
      ECPublicKey referencePublic = (ECPublicKey)reference.getPublic();
      KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
      ECPublicKey publicKey = (ECPublicKey)pair.getPublic();
      short length;
      if (selector == 7) {
        length = referencePublic.getB(field, (short)0);
        field[(short)(length - 1)] ^= 1;
        publicKey.setB(field, (short)0, length);
      } else {
        length = referencePublic.getA(field, (short)0);
        publicKey.setA(field, (short)0, length);
      }
      pair.genKeyPair();
      if (selector == 7) return (byte)0x31;
      ECPrivateKey privateKey = (ECPrivateKey)pair.getPrivate();
      if (publicKey.getA(other, (short)0) != length ||
          Util.arrayCompare(field, (short)0, other, (short)0, length) != 0 ||
          privateKey.getA(other, (short)0) != length ||
          Util.arrayCompare(field, (short)0, other, (short)0, length) != 0)
        return (byte)0x32;
      return ecdsaRoundTrip(privateKey, publicKey) ? (byte)1 : (byte)0x33;
    }
    if (selector != 9) return (byte)0xff;
    KeyPair ec = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
    ECPublicKey ecPublic = (ECPublicKey)ec.getPublic();
    ec.genKeyPair();
    ecPublic.getW(field, (short)0);
    short primeLength = ecPublic.getField(other, (short)0);
    byte[] prime = new byte[primeLength];
    Util.arrayCopyNonAtomic(other, (short)0, prime, (short)0, primeLength);
    ec.genKeyPair();
    ecPublic.getW(other, (short)0);
    if (Util.arrayCompare(field, (short)0, other, (short)0, (short)65) == 0)
      return (byte)0x34;
    if (ecPublic.getField(other, (short)0) != primeLength ||
        Util.arrayCompare(prime, (short)0, other, (short)0, primeLength) != 0)
      return (byte)0x35;
    if (!ecdsaRoundTrip((ECPrivateKey)ec.getPrivate(), ecPublic)) return (byte)0x36;
    KeyPair rsa = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_512);
    RSAPublicKey rsaPublic = (RSAPublicKey)rsa.getPublic();
    rsa.genKeyPair();
    rsaPublic.getModulus(field, (short)0);
    rsa.genKeyPair();
    rsaPublic.getModulus(other, (short)0);
    if (Util.arrayCompare(field, (short)0, other, (short)0, (short)64) == 0)
      return (byte)0x37;
    short exponentLength = rsaPublic.getExponent(other, (short)0);
    return exponentLength >= 3 && other[(short)(exponentLength - 1)] == 1 &&
        other[(short)(exponentLength - 2)] == 0 &&
        other[(short)(exponentLength - 3)] == 1 ? (byte)1 : (byte)0x38;
  }

  // RV-20261106-18: Signature buffers the whole message up to 32,767 bytes.
  // Mode 0 signs and verifies exactly 32,767 bytes in 1 KiB updates, mode 2
  // 16,384 bytes; mode 1 feeds 32,768 bytes (CryptoException.ILLEGAL_USE
  // when growth has the RAM; the old and new buffers coexist while growing).
  // output[0]: 1 success, 0x70 ArrayIndexOutOfBounds,
  // 0x71/0x72 SystemException/CryptoException, 0x7f other. output[1] holds
  // the exception reason; in mode 1 it is (reason << 4) | 1 when a
  // re-initialized signature then signs and verifies a short message.
  private static void runSignatureLimit(byte mode, byte[] output) {
    output[0] = (byte)0x7f;
    output[1] = 0;
    KeyPair pair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
    pair.genKeyPair();
    ECPrivateKey privateKey = (ECPrivateKey)pair.getPrivate();
    ECPublicKey publicKey = (ECPublicKey)pair.getPublic();
    Signature signature = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
    byte[] chunk = JCSystem.makeTransientByteArray((short)1024, JCSystem.CLEAR_ON_DESELECT);
    for (short i = 0; i < (short)1024; i++) chunk[i] = (byte)i;
    byte[] signed = new byte[(short)80];
    short total = mode == 2 ? (short)16384 : (short)32767;
    boolean overflow = mode == 1;
    try {
      signature.init(privateKey, Signature.MODE_SIGN);
      short signedLength = feed(signature, chunk, total, overflow, signed);
      if (!overflow) {
        signature.init(publicKey, Signature.MODE_VERIFY);
        short remaining = total;
        while (remaining > (short)1024) {
          signature.update(chunk, (short)0, (short)1024);
          remaining -= (short)1024;
        }
        output[0] = signature.verify(chunk, (short)0, remaining, signed, (short)0,
            signedLength) ? (byte)1 : (byte)0x7e;
        return;
      }
      output[0] = (byte)0x7d;
    } catch (ArrayIndexOutOfBoundsException exception) {
      output[0] = (byte)0x70;
    } catch (SystemException exception) {
      output[0] = (byte)0x71;
      output[1] = (byte)exception.getReason();
    } catch (CryptoException exception) {
      output[0] = (byte)0x72;
      output[1] = (byte)exception.getReason();
    } catch (Exception exception) {
      output[0] = (byte)0x7f;
    }
    if (overflow) {
      try {
        output[1] = (byte)((output[1] << 4) |
            (ecdsaRoundTrip(privateKey, publicKey) ? 1 : 0));
      } catch (Exception exception) {
        output[1] = (byte)((output[1] << 4) | 0x0f);
      }
    }
  }

  // Signs `total` bytes of repeated chunk data; with `overflow`, one more byte
  // goes through update() first, so the total exceeds `total` by one.
  private static short feed(Signature signature, byte[] chunk, short total,
                            boolean overflow, byte[] signed) {
    if (overflow) signature.update(chunk, (short)0, (short)1);
    short remaining = total;
    while (remaining > (short)1024) {
      signature.update(chunk, (short)0, (short)1024);
      remaining -= (short)1024;
    }
    return signature.sign(chunk, (short)0, remaining, signed, (short)0);
  }

  private static boolean ecdsaRoundTrip(ECPrivateKey privateKey, ECPublicKey publicKey) {
    Signature signature = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
    byte[] message = {(byte)0x52, (byte)0x35, (byte)0x38};
    byte[] signed = new byte[(short)80];
    signature.init(privateKey, Signature.MODE_SIGN);
    short length = signature.sign(message, (short)0, (short)message.length, signed, (short)0);
    signature.init(publicKey, Signature.MODE_VERIFY);
    return signature.verify(message, (short)0, (short)message.length, signed, (short)0, length);
  }

  private static byte runRsaKeyPair(byte selector, boolean existingKeys) {
    byte algorithm;
    short size;
    switch (selector) {
    case 0: algorithm = KeyPair.ALG_RSA; size = KeyBuilder.LENGTH_RSA_512; break;
    case 1: algorithm = KeyPair.ALG_RSA_CRT; size = KeyBuilder.LENGTH_RSA_512; break;
    case 2: algorithm = KeyPair.ALG_RSA; size = KeyBuilder.LENGTH_RSA_1024; break;
    case 3: algorithm = KeyPair.ALG_RSA_CRT; size = KeyBuilder.LENGTH_RSA_1024; break;
    case 4: algorithm = KeyPair.ALG_RSA; size = KeyBuilder.LENGTH_RSA_3072; break;
    case 5: algorithm = KeyPair.ALG_RSA_CRT; size = KeyBuilder.LENGTH_RSA_3072; break;
    case 6: algorithm = KeyPair.ALG_RSA; size = KeyBuilder.LENGTH_RSA_4096; break;
    case 7: algorithm = KeyPair.ALG_RSA_CRT; size = KeyBuilder.LENGTH_RSA_4096; break;
    default: return (byte)0xff;
    }
    KeyPair pair;
    try {
      if (existingKeys) {
        RSAPublicKey suppliedPublic = (RSAPublicKey)KeyBuilder.buildKey(
            KeyBuilder.TYPE_RSA_PUBLIC, size, false);
        PrivateKey suppliedPrivate =
            (PrivateKey)KeyBuilder.buildKey(
                algorithm == KeyPair.ALG_RSA ? KeyBuilder.TYPE_RSA_PRIVATE
                    : KeyBuilder.TYPE_RSA_CRT_PRIVATE, size, false);
        pair = new KeyPair(suppliedPublic, suppliedPrivate);
        if (pair.getPublic() != suppliedPublic || pair.getPrivate() != suppliedPrivate)
          return (byte)0x18;
        byte[] exponent = {17};
        suppliedPublic.setExponent(exponent, (short)0, (short)1);
      } else {
        pair = new KeyPair(algorithm, size);
      }
      pair.genKeyPair();
    } catch (CryptoException exception) {
      return (byte)(0x10 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x1f;
    }
    RSAPublicKey publicKey;
    Key privateKey;
    try {
      publicKey = (RSAPublicKey)pair.getPublic();
      privateKey = (Key)pair.getPrivate();
      if (!publicKey.isInitialized() || !privateKey.isInitialized()) return (byte)0x20;
      byte[] modulus = new byte[(short)(size / 8)];
      if (publicKey.getModulus(modulus, (short)0) != modulus.length ||
          modulus[0] >= 0) return (byte)0x21;
      byte[] exponent = new byte[(short)(size / 8)];
      short exponentLength = publicKey.getExponent(exponent, (short)0);
      if (!containsNonzero(modulus)) return (byte)0x21;
      if (existingKeys) {
        if (exponentLength != 1 || exponent[0] != 17) return (byte)0x21;
      } else if (exponent[(short)(exponent.length - 1)] != 1 ||
          exponent[(short)(exponent.length - 2)] != 0 ||
          exponent[(short)(exponent.length - 3)] != 1) return (byte)0x21;
      if (algorithm == KeyPair.ALG_RSA) {
        RSAPrivateKey rsaPrivate = (RSAPrivateKey)privateKey;
        byte[] privateExponent = new byte[(short)(size / 8)];
        rsaPrivate.getExponent(privateExponent, (short)0);
        if (!containsNonzero(privateExponent)) return (byte)0x22;
        Signature signature = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1,
            false);
        byte[] message = {(byte)0x4a,(byte)0x43,(byte)0x56,(byte)0x4d};
        byte[] signed = new byte[(short)(size / 8)];
        signature.init(rsaPrivate, Signature.MODE_SIGN);
        short signedLength = signature.sign(message, (short)0,
            (short)message.length, signed, (short)0);
        signature.init(publicKey, Signature.MODE_VERIFY);
        if (!signature.verify(message, (short)0, (short)message.length, signed,
            (short)0, signedLength)) return (byte)0x23;
      } else {
        RSAPrivateCrtKey crt = (RSAPrivateCrtKey)privateKey;
        byte[] part = new byte[(short)(size / 16)];
        if (crt.getP(part, (short)0) <= 0 || !containsNonzero(part) ||
            crt.getQ(part, (short)0) <= 0 || !containsNonzero(part) ||
            crt.getDP1(part, (short)0) <= 0 || !containsNonzero(part) ||
            crt.getDQ1(part, (short)0) <= 0 || !containsNonzero(part) ||
            crt.getPQ(part, (short)0) <= 0 || !containsNonzero(part)) return (byte)0x24;
        if (size <= KeyBuilder.LENGTH_RSA_1024 ||
            size == KeyBuilder.LENGTH_RSA_4096) {
          byte[] message = {(byte)0x43,(byte)0x52,(byte)0x54,(byte)0x21};
          byte[] signed = new byte[(short)(size / 8)];
          Signature signature = Signature.getInstance(
              Signature.ALG_RSA_SHA_PKCS1, false);
          try {
            signature.init(crt, Signature.MODE_SIGN);
          } catch (CryptoException exception) {
            return (byte)(0x40 | exception.getReason());
          }
          short signedLength;
          try {
            signedLength = signature.sign(message, (short)0,
                (short)message.length, signed, (short)0);
          } catch (CryptoException exception) {
            return (byte)(0x50 | exception.getReason());
          }
          try {
            signature.init(publicKey, Signature.MODE_VERIFY);
          } catch (CryptoException exception) {
            return (byte)(0x70 | exception.getReason());
          }
          try {
            if (!signature.verify(message, (short)0, (short)message.length,
                signed, (short)0, signedLength)) return (byte)0x25;
          } catch (CryptoException exception) {
            return (byte)(0x80 | exception.getReason());
          }

          byte[] ciphertext = new byte[(short)(size / 8)];
          Cipher cipher = Cipher.getInstance(Cipher.ALG_RSA_PKCS1, false);
          try {
            cipher.init(publicKey, Cipher.MODE_ENCRYPT);
          } catch (CryptoException exception) {
            return (byte)(0x90 | exception.getReason());
          }
          short ciphertextLength;
          try {
            ciphertextLength = cipher.doFinal(message, (short)0,
                (short)message.length, ciphertext, (short)0);
          } catch (CryptoException exception) {
            return (byte)(0xa0 | exception.getReason());
          }
          byte[] recovered = new byte[(short)(size / 8)];
          try {
            cipher.init(crt, Cipher.MODE_DECRYPT);
          } catch (CryptoException exception) {
            return (byte)(0x60 | exception.getReason());
          }
          short recoveredLength;
          try {
            recoveredLength = cipher.doFinal(ciphertext, (short)0,
                ciphertextLength, recovered, (short)0);
          } catch (CryptoException exception) {
            return (byte)(0xb0 | exception.getReason());
          }
          if (recoveredLength != message.length ||
              !equal(message, recovered, recoveredLength)) return (byte)0x26;
        }
      }
    } catch (CryptoException exception) {
      return (byte)(0x30 | exception.getReason());
    } catch (Exception exception) {
      return (byte)0x3f;
    }
    return 1;
  }

  private static boolean containsNonzero(byte[] value) {
    byte aggregate = 0;
    for (short i = 0; i < value.length; i++) aggregate |= value[i];
    return aggregate != 0;
  }

  private static byte runRandom(byte algorithm, byte operation) {
    RandomData.OneShot oneShot = null;
    RandomData random;
    if (operation == 0) {
      random = RandomData.getInstance(algorithm);
    } else {
      oneShot = RandomData.OneShot.open(algorithm);
      random = oneShot;
    }
    try {
      byte[] seed = new byte[16];
      byte[] area = new byte[132];
      area[1] = 0x35;
      area[130] = 0x53;
      random.setSeed(seed, (short)0, (short)seed.length);
      if (random.getAlgorithm() != algorithm ||
          random.nextBytes(area, (short)2, (short)128) != 130 ||
          area[1] != 0x35 || area[130] != 0x53) return 0;
      byte[] prior = new byte[16];
      Util.arrayCopyNonAtomic(area, (short)2, prior, (short)0, (short)16);
      random.setSeed(seed, (short)0, (short)seed.length);
      random.generateData(area, (short)2, (short)16);
      return Util.arrayCompare(area, (short)2, prior, (short)0, (short)16) != 0
          ? (byte)1 : (byte)0;
    } finally {
      if (oneShot != null) oneShot.close();
    }
  }

  private static short runAead(byte algorithm, byte operation, byte[] input,
                              short length, byte[] output) {
    boolean ccm = algorithm == 1;
    boolean decrypt = (operation & 1) != 0;
    short tagLength = (operation & 8) == 0 ? (short)16 : (short)8;
    // Operation bit 0x20 (with 0x10): input[2] is the AES key length, input[3]
    // the tag length, and the key follows, before the nonce. Otherwise the
    // key is 16 zero bytes.
    boolean vectorKey = (operation & 0x20) != 0;
    short keyLength = vectorKey ? (short)(input[2] & 0xff) : (short)16;
    if (vectorKey) tagLength = (short)(input[3] & 0xff);
    if (aeadKeys == null) {
      aeadKeys = new AESKey[3];
      aeadCiphers = new AEADCipher[4];
      zeroKey = new byte[16];
    }
    short keySlot = (short)(keyLength / 8 - 2);
    if (aeadKeys[keySlot] == null) {
      aeadKeys[keySlot] = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
          (short)(keyLength * 8), false);
    }
    AESKey key = aeadKeys[keySlot];
    if (vectorKey) {
      key.setKey(input, (short)4);
    } else {
      key.setKey(zeroKey, (short)0);
    }
    byte raw = ccm ? AEADCipher.CIPHER_AES_CCM : AEADCipher.CIPHER_AES_GCM;
    byte legacy = ccm ? AEADCipher.ALG_AES_CCM : AEADCipher.ALG_AES_GCM;
    short cipherSlot = (short)((ccm ? 2 : 0) + ((operation & 4) != 0 ? 1 : 0));
    if (aeadCiphers[cipherSlot] == null) {
      if ((operation & 4) != 0) {
        aeadCiphers[cipherSlot] = (AEADCipher)Cipher.getInstance(raw, Cipher.PAD_NULL, false);
      } else {
        aeadCiphers[cipherSlot] = (AEADCipher)Cipher.getInstance(legacy, false);
      }
    }
    AEADCipher cipher = aeadCiphers[cipherSlot];
    if (cipher.getAlgorithm() != legacy || cipher.getCipherAlgorithm() != raw ||
        cipher.getPaddingAlgorithm() != Cipher.PAD_NULL)
      ISOException.throwIt(ISO7816.SW_DATA_INVALID);
    byte mode = decrypt ? Cipher.MODE_DECRYPT : Cipher.MODE_ENCRYPT;
    short aadLength = (short)(input[0] & 0xff);
    // Operation bit 0x10: input[1] is the nonce length and the nonce follows
    // it; otherwise the nonce is 12 bytes at offset 1.
    short nonceOffset = (short)1;
    short nonceLength = (short)12;
    if ((operation & 0x10) != 0) {
      nonceLength = (short)(input[1] & 0xff);
      nonceOffset = vectorKey ? (short)(4 + keyLength) : (short)2;
    }
    short aadStart = (short)(nonceOffset + nonceLength);
    short offset = (short)(aadStart + aadLength);
    short payload = (short)(length - offset);
    if (decrypt) payload -= tagLength;
    try {
      if (ccm) {
        cipher.init(key, mode, input, nonceOffset, nonceLength, aadLength, payload, tagLength);
      } else {
        cipher.init(key, mode, input, nonceOffset, nonceLength);
      }
    } catch (CryptoException exception) {
      output[0] = (byte)0xCE;
      output[1] = (byte)exception.getReason();
      return 2;
    }
    short aadSplit = (short)(aadLength / 2);
    cipher.updateAAD(input, aadStart, aadSplit);
    cipher.updateAAD(input, (short)(aadStart + aadSplit), (short)(aadLength - aadSplit));
    short split = (short)(payload / 2);
    short written = cipher.update(input, offset, split, output, (short)0);
    written += cipher.doFinal(input, (short)(offset + split),
        (short)(payload - split), output, written);
    if (decrypt) {
      if (!cipher.verifyTag(input, (short)(offset + payload), tagLength, tagLength)) {
        output[0] = 0;
        return 1;
      }
      output[written++] = 1;
    } else {
      written += cipher.retrieveTag(output, written, tagLength);
    }
    return written;
  }

  private static short runChecksum(byte algorithm, byte operation, byte[] input,
                                   short length, byte[] output) {
    Checksum checksum = Checksum.getInstance(algorithm, false);
    if (checksum.getAlgorithm() != algorithm)
      ISOException.throwIt(ISO7816.SW_DATA_INVALID);
    short offset = 0;
    if (operation != 0) {
      offset = (short)2;
      if (algorithm == Checksum.ALG_ISO3309_CRC32) offset = (short)4;
      checksum.init(input, (short)0, offset);
      length -= offset;
    }
    short split = (short)(length / 2);
    checksum.update(input, offset, split);
    short result = checksum.doFinal(input, (short)(offset + split),
        (short)(length - split), output, (short)0);
    if (operation != 0)
      result += checksum.doFinal(input, offset, length, output, result);
    return result;
  }

  private static short runDigest(byte algorithm, byte[] input,
                                 short inputLength, byte[] output) {
    MessageDigest digest = MessageDigest.getInstance(algorithm, false);
    short split = (short)(inputLength / 2);
    if (split > 0) digest.update(input, (short)0, split);
    return digest.doFinal(input, split, (short)(inputLength - split), output,
                          (short)0);
  }

  private static boolean runRsaKey(byte selector) {
    byte[] modulus = new byte[(short)64];
    byte[] exponent = {(byte)0x01, (byte)0x00, (byte)0x01};
    for (short i = 0; i < modulus.length; i++) modulus[i] = (byte)(i + 1);
    modulus[0] = (byte)0x7f;
    if (selector == 0 || selector == 1 || selector == 3) {
      byte type = selector == 0 ? KeyBuilder.TYPE_RSA_PUBLIC :
          selector == 3 ? KeyBuilder.TYPE_RSA_PRIVATE_TRANSIENT_RESET :
          KeyBuilder.TYPE_RSA_PRIVATE;
      Key key = KeyBuilder.buildKey(type, KeyBuilder.LENGTH_RSA_512, false);
      if (selector == 0) {
        RSAPublicKey rsa = (RSAPublicKey)key;
        rsa.setModulus(modulus, (short)0, (short)modulus.length);
        rsa.setExponent(exponent, (short)0, (short)exponent.length);
        if (!rsa.isInitialized()) return false;
        byte[] output = new byte[(short)64];
        return rsa.getModulus(output, (short)0) == 64 &&
            equal(modulus, output, (short)64) &&
            rsa.getExponent(output, (short)0) == 3 &&
            output[0] == 1 && output[1] == 0 && output[2] == 1;
      }
      RSAPrivateKey rsa = (RSAPrivateKey)key;
      rsa.setModulus(modulus, (short)0, (short)modulus.length);
      rsa.setExponent(modulus, (short)0, (short)modulus.length);
      if (!rsa.isInitialized()) return false;
      byte[] output = new byte[(short)64];
      return rsa.getModulus(output, (short)0) == 64 &&
          equal(modulus, output, (short)64) &&
          rsa.getExponent(output, (short)0) == 64 &&
          equal(modulus, output, (short)64);
    }
    if (selector == 2 || selector == 4) {
      byte type = selector == 2 ? KeyBuilder.TYPE_RSA_CRT_PRIVATE :
          KeyBuilder.TYPE_RSA_CRT_PRIVATE_TRANSIENT_DESELECT;
      RSAPrivateCrtKey rsa = (RSAPrivateCrtKey)KeyBuilder.buildKey(
          type, KeyBuilder.LENGTH_RSA_512, false);
      byte[] component = new byte[(short)32];
      for (short i = 0; i < component.length; i++) component[i] = (byte)(i + 2);
      rsa.setP(component, (short)0, (short)component.length);
      rsa.setQ(component, (short)0, (short)component.length);
      rsa.setDP1(component, (short)0, (short)component.length);
      rsa.setDQ1(component, (short)0, (short)component.length);
      rsa.setPQ(component, (short)0, (short)component.length);
      if (!rsa.isInitialized()) return false;
      byte[] output = new byte[(short)32];
      return rsa.getP(output, (short)0) == 32 && equal(component, output, (short)32) &&
          rsa.getQ(output, (short)0) == 32 && equal(component, output, (short)32) &&
          rsa.getDP1(output, (short)0) == 32 && equal(component, output, (short)32) &&
          rsa.getDQ1(output, (short)0) == 32 && equal(component, output, (short)32) &&
          rsa.getPQ(output, (short)0) == 32 && equal(component, output, (short)32);
    }
    return false;
  }

  private static boolean equal(byte[] left, byte[] right, short length) {
    for (short i = 0; i < length; i++) if (left[i] != right[i]) return false;
    return true;
  }

  // Operation 1 only decrypts a host ciphertext (bytes 131..194) and
  // reports a CryptoException as CE <reason>, for padding vectors.
  private static short runRsaCipher(byte algorithm, byte operation,
                                    byte[] parameters, byte[] output) {
    if (parameters.length < 132) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    RSAPublicKey publicKey = (RSAPublicKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_RSA_PUBLIC, KeyBuilder.LENGTH_RSA_512, false);
    RSAPrivateKey privateKey = (RSAPrivateKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_RSA_PRIVATE, KeyBuilder.LENGTH_RSA_512, false);
    publicKey.setModulus(parameters, (short)0, (short)64);
    publicKey.setExponent(parameters, (short)64, (short)3);
    privateKey.setModulus(parameters, (short)0, (short)64);
    privateKey.setExponent(parameters, (short)67, (short)64);
    short messageLength = (short)(parameters.length - 131);
    if (operation == 1) {
      Cipher decryptor = Cipher.getInstance(algorithm, false);
      decryptor.init(privateKey, Cipher.MODE_DECRYPT);
      try {
        return decryptor.doFinal(parameters, (short)131, messageLength,
            output, (short)0);
      } catch (CryptoException exception) {
        output[0] = (byte)0xCE;
        output[1] = (byte)exception.getReason();
        return 2;
      }
    }
    byte[] encrypted = new byte[(short)64];
    byte[] plaintext = new byte[(short)64];
    Cipher cipher = Cipher.getInstance(algorithm, false);
    cipher.init(publicKey, Cipher.MODE_ENCRYPT);
    short encryptedLength = cipher.doFinal(parameters, (short)131,
        messageLength, encrypted, (short)0);
    cipher.init(privateKey, Cipher.MODE_DECRYPT);
    short plaintextLength = cipher.doFinal(encrypted, (short)0,
        encryptedLength, plaintext, (short)0);
    if (plaintextLength != messageLength ||
        !equal(parameters, (short)131, plaintext, (short)0, messageLength))
      ISOException.throwIt(ISO7816.SW_UNKNOWN);
    for (short i = 0; i < plaintextLength; i++) output[i] = plaintext[i];
    return plaintextLength;
  }

  private static boolean equal(byte[] left, short leftOffset, byte[] right,
                               short rightOffset, short length) {
    for (short i = 0; i < length; i++)
      if (left[(short)(leftOffset + i)] != right[(short)(rightOffset + i)])
        return false;
    return true;
  }

  private static short runRsaSignature(byte algorithm, byte operation,
                                       byte[] parameters, byte[] output) {
    if (algorithm == Signature.ALG_RSA_SHA_ISO9796_MR)
      return runRsaMessageRecovery(operation, parameters, output);
    boolean pss = algorithm == Signature.ALG_RSA_SHA_PKCS1_PSS ||
        algorithm == Signature.ALG_RSA_SHA_224_PKCS1_PSS ||
        algorithm == Signature.ALG_RSA_SHA_256_PKCS1_PSS ||
        algorithm == Signature.ALG_RSA_SHA_384_PKCS1_PSS ||
        algorithm == Signature.ALG_RSA_SHA_512_PKCS1_PSS;
    short keyLength = (short)(algorithm == Signature.ALG_RSA_SHA_ISO9796 ||
        algorithm == Signature.ALG_RSA_SHA_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_PKCS1_PSS ? 64 :
        algorithm == Signature.ALG_RSA_SHA_512_PKCS1_PSS && (operation & 4) != 0
            ? 92 : algorithm == Signature.ALG_RSA_SHA_384_PKCS1_PSS ? 112 : 96);
    short hashLength = (short)(algorithm == Signature.ALG_RSA_SHA_ISO9796 ||
        algorithm == Signature.ALG_RSA_SHA_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_PKCS1_PSS ? 20 :
        algorithm == Signature.ALG_RSA_SHA_224_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_224_PKCS1_PSS ? 28 :
        algorithm == Signature.ALG_RSA_SHA_256_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_256_PKCS1_PSS ? 32 :
        algorithm == Signature.ALG_RSA_SHA_384_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_384_PKCS1_PSS ? 48 :
        algorithm == Signature.ALG_RSA_SHA_512_PKCS1 ||
        algorithm == Signature.ALG_RSA_SHA_512_PKCS1_PSS ? 64 : 0);
    if (hashLength == 0)
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    byte baseOperation = (byte)(operation & 3);
    boolean parameterized = (operation & 4) != 0;
    boolean signing = baseOperation == 0 || baseOperation == 2;
    boolean precomputed = baseOperation == 2 || baseOperation == 3;
    short keyTypeLength = keyLength == 64 ? KeyBuilder.LENGTH_RSA_512 :
        keyLength == 92 ? KeyBuilder.LENGTH_RSA_736 :
        keyLength == 112 ? KeyBuilder.LENGTH_RSA_896 : KeyBuilder.LENGTH_RSA_768;
    Key key;
    byte[] message;
    byte[] expected = null;
    if (signing) {
      if (parameters.length < 2 * keyLength + (precomputed ? hashLength : (short)0))
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      RSAPrivateKey privateKey = (RSAPrivateKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_RSA_PRIVATE, keyTypeLength, false);
      privateKey.setModulus(parameters, (short)0, keyLength);
      privateKey.setExponent(parameters, keyLength, keyLength);
      key = privateKey;
      short messageOffset = (short)(2 * keyLength);
      short messageLength = (short)(parameters.length - messageOffset);
      if (precomputed && messageLength != hashLength)
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      message = new byte[messageLength];
      for (short i = 0; i < messageLength; i++)
        message[i] = parameters[(short)(messageOffset + i)];
    } else {
      if (parameters.length < keyLength + 1 + 3 + keyLength +
          (precomputed ? hashLength : (short)0))
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      short exponentLength = (short)(parameters[keyLength] & 0xff);
      if (exponentLength == 0 || exponentLength > 8)
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      short messageOffset = (short)(keyLength + 1 + exponentLength);
      short signatureOffset = (short)(parameters.length - keyLength);
      short messageLength = (short)(signatureOffset - messageOffset);
      if (messageLength < 0 || (precomputed && messageLength != hashLength))
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      RSAPublicKey publicKey = (RSAPublicKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_RSA_PUBLIC, keyTypeLength, false);
      publicKey.setModulus(parameters, (short)0, keyLength);
      publicKey.setExponent(parameters, (short)(keyLength + 1), exponentLength);
      key = publicKey;
      message = new byte[messageLength];
      for (short i = 0; i < messageLength; i++)
        message[i] = parameters[(short)(messageOffset + i)];
      expected = new byte[keyLength];
      for (short i = 0; i < keyLength; i++)
        expected[i] = parameters[(short)(signatureOffset + i)];
    }
    Signature signature = Signature.getInstance(algorithm, false);
    if (parameterized) {
      if (!pss) ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
      byte[] pssParameters = {(byte)0, (byte)0};
      signature.init(key, signing ? Signature.MODE_SIGN : Signature.MODE_VERIFY,
          pssParameters, (short)0, (short)2);
    } else {
      signature.init(key, signing ? Signature.MODE_SIGN : Signature.MODE_VERIFY);
    }
    if (signing) {
      if (!pss) {
        if (precomputed)
          return signature.signPreComputedHash(message, (short)0,
              (short)message.length, output, (short)0);
        return signature.sign(message, (short)0, (short)message.length,
            output, (short)0);
      }
      short signatureLength;
      if (precomputed) {
        signatureLength = signature.signPreComputedHash(message, (short)0,
            (short)message.length, output, (short)0);
      } else {
        signatureLength = signature.sign(message, (short)0,
            (short)message.length, output, (short)0);
      }
      RSAPublicKey publicKey = (RSAPublicKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_RSA_PUBLIC, keyTypeLength, false);
      publicKey.setModulus(parameters, (short)0, keyLength);
      byte[] publicExponent = {(byte)1, (byte)0, (byte)1};
      publicKey.setExponent(publicExponent, (short)0, (short)3);
      if (parameterized) {
        byte[] pssParameters = {(byte)0, (byte)0};
        signature.init(publicKey, Signature.MODE_VERIFY, pssParameters,
            (short)0, (short)2);
      } else {
        signature.init(publicKey, Signature.MODE_VERIFY);
      }
      boolean valid = precomputed
          ? signature.verifyPreComputedHash(message, (short)0,
              (short)message.length, output, (short)0, signatureLength)
          : signature.verify(message, (short)0, (short)message.length,
              output, (short)0, signatureLength);
      output[0] = valid ? (byte)1 : (byte)0;
      return (short)1;
    }
    boolean valid = precomputed
        ? signature.verifyPreComputedHash(message, (short)0,
            (short)message.length, expected, (short)0, (short)expected.length)
        : signature.verify(message, (short)0, (short)message.length,
            expected, (short)0, (short)expected.length);
    output[0] = valid ? (byte)1 : (byte)0;
    return (short)1;
  }

  private static short runRsaMessageRecovery(byte operation, byte[] parameters,
                                             byte[] output) {
    final short keyLength = 64;
    final short messageOffset = 68;
    if (operation == 0) {
      if (parameters.length < 2 * keyLength)
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      RSAPrivateKey privateKey = (RSAPrivateKey)KeyBuilder.buildKey(
          KeyBuilder.TYPE_RSA_PRIVATE, KeyBuilder.LENGTH_RSA_512, false);
      privateKey.setModulus(parameters, (short)0, keyLength);
      privateKey.setExponent(parameters, keyLength, keyLength);
      SignatureMessageRecovery signature = (SignatureMessageRecovery)
          Signature.getInstance(Signature.ALG_RSA_SHA_ISO9796_MR, false);
      signature.init(privateKey, Signature.MODE_SIGN);
      short messageLength = (short)(parameters.length - 2 * keyLength);
      short[] recoveredLength = new short[1];
      short resultLength = signature.sign(parameters, (short)(2 * keyLength),
          messageLength, output, (short)0, recoveredLength, (short)0);
      output[resultLength] = (byte)(recoveredLength[0] >> 8);
      output[(short)(resultLength + 1)] = (byte)recoveredLength[0];
      return (short)(resultLength + 2);
    }
    if (operation != 1 && operation != 2 && operation != 3)
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    if (parameters.length < messageOffset + keyLength)
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    short exponentLength = (short)(parameters[keyLength] & 0xff);
    if (exponentLength == 0 || parameters.length < keyLength + 1 + exponentLength + keyLength)
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    short messageOffsetActual = (short)(keyLength + 1 + exponentLength);
    short signatureOffset = (short)(parameters.length - keyLength);
    short messageLength = (short)(signatureOffset - messageOffsetActual);
    RSAPublicKey publicKey = (RSAPublicKey)KeyBuilder.buildKey(
        KeyBuilder.TYPE_RSA_PUBLIC, KeyBuilder.LENGTH_RSA_512, false);
    publicKey.setModulus(parameters, (short)0, keyLength);
    publicKey.setExponent(parameters, (short)(keyLength + 1), exponentLength);
    byte[] signatureData = new byte[keyLength];
    for (short i = 0; i < keyLength; i++)
      signatureData[i] = parameters[(short)(signatureOffset + i)];
    SignatureMessageRecovery signature = (SignatureMessageRecovery)
        Signature.getInstance(Signature.ALG_RSA_SHA_ISO9796_MR, false);
    signature.init(publicKey, Signature.MODE_VERIFY);
    short recoveredLength = signature.beginVerify(signatureData, (short)0,
        keyLength);
    if (recoveredLength < 0 || recoveredLength > messageLength)
      ISOException.throwIt(ISO7816.SW_UNKNOWN);
    for (short i = 0; i < recoveredLength; i++)
      if (signatureData[i] != parameters[(short)(messageOffsetActual + i)])
        ISOException.throwIt(ISO7816.SW_UNKNOWN);
    short suffixOffset = (short)(messageOffsetActual + recoveredLength);
    short suffixLength = (short)(messageLength - recoveredLength);
    if (operation == 2 && suffixLength > 0)
      parameters[suffixOffset] ^= 1;
    if (operation == 3) {
      JCSystem.beginTransaction();
      signature.update(parameters, suffixOffset, suffixLength);
      JCSystem.abortTransaction();
    } else {
      signature.update(parameters, suffixOffset, suffixLength);
    }
    output[0] = signature.verify(new byte[0], (short)0, (short)0)
        ? (byte)1 : (byte)0;
    output[1] = (byte)(recoveredLength >> 8);
    output[2] = (byte)recoveredLength;
    return (short)3;
  }

  private static RSAPublicKey[] vectorRsaKeys;
  private static RSAPublicKey vectorRsaKey;
  private static Signature vectorRsa;

  private static RSAPrivateKey[] vectorRsaPrivates;
  private static RSAPrivateKey vectorRsaPrivate;
  private static Cipher vectorRsaCipher;

  // Wycheproof RSA: P1 is the Signature or Cipher algorithm. P2 = 0 sets the
  // retained public key (exponent length, exponent, modulus; 2048 or 3072
  // bits); P2 = 1 verifies (u2 message length, message, signature); P2 = 2
  // sets the retained private key (u2 modulus length, modulus, private
  // exponent); P2 = 3 decrypts the data and returns the plaintext, or 0xCE
  // when decryption throws CryptoException.
  private static short runVectorRsaVerify(byte algorithm, byte operation, byte[] input,
                                          short inputLength, byte[] output) {
    try {
      if (operation == 2) {
        short modulusLength = Util.getShort(input, (short)0);
        if (vectorRsaPrivates == null) vectorRsaPrivates = new RSAPrivateKey[2];
        short slot = modulusLength == (short)256 ? (short)0 : (short)1;
        if (vectorRsaPrivates[slot] == null) {
          vectorRsaPrivates[slot] = (RSAPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PRIVATE,
              (short)(modulusLength * 8), false);
        }
        vectorRsaPrivate = vectorRsaPrivates[slot];
        vectorRsaPrivate.setModulus(input, (short)2, modulusLength);
        vectorRsaPrivate.setExponent(input, (short)(2 + modulusLength),
            (short)(inputLength - 2 - modulusLength));
        output[0] = 1;
        return 1;
      }
      if (operation == 3) {
        if (vectorRsaCipher == null || vectorRsaCipher.getAlgorithm() != algorithm) {
          vectorRsaCipher = Cipher.getInstance(algorithm, false);
        }
        vectorRsaCipher.init(vectorRsaPrivate, Cipher.MODE_DECRYPT);
        try {
          return vectorRsaCipher.doFinal(input, (short)0, inputLength, output, (short)0);
        } catch (CryptoException exception) {
          // Wycheproof checks rejection; the reason (length or padding) is the card's choice.
          output[0] = (byte)0xCE;
          return 1;
        }
      }
      if (operation == 0) {
        short exponentLength = (short)(input[0] & 0xff);
        short modulusLength = (short)(inputLength - 1 - exponentLength);
        if (vectorRsaKeys == null) vectorRsaKeys = new RSAPublicKey[2];
        short slot = modulusLength == (short)256 ? (short)0 : (short)1;
        if (vectorRsaKeys[slot] == null) {
          vectorRsaKeys[slot] = (RSAPublicKey)KeyBuilder.buildKey(KeyBuilder.TYPE_RSA_PUBLIC,
              (short)(modulusLength * 8), false);
        }
        vectorRsaKey = vectorRsaKeys[slot];
        vectorRsaKey.setExponent(input, (short)1, exponentLength);
        vectorRsaKey.setModulus(input, (short)(1 + exponentLength), modulusLength);
        output[0] = 1;
        return 1;
      }
      if (vectorRsa == null || vectorRsa.getAlgorithm() != algorithm) {
        vectorRsa = Signature.getInstance(algorithm, false);
      }
      vectorRsa.init(vectorRsaKey, Signature.MODE_VERIFY);
      short messageLength = Util.getShort(input, (short)0);
      short signatureOffset = (short)(2 + messageLength);
      output[0] = vectorRsa.verify(input, (short)2, messageLength, input, signatureOffset,
          (short)(inputLength - signatureOffset)) ? (byte)1 : (byte)0;
      return 1;
    } catch (CryptoException exception) {
      output[0] = (byte)0xCE;
      output[1] = (byte)exception.getReason();
      return 2;
    }
  }

  private static HMACKey vectorHmacKey;
  private static short vectorHmacKeyLength;
  private static Signature vectorHmac;

  // Wycheproof HMAC vectors: P1 is the Signature algorithm, P2 is 0 (sign,
  // returns the full MAC) or 1 (verify the tag after the message); input is
  // key length, key, message length, message[, tag]. The key object is
  // reallocated only when the key length changes.
  private static short runVectorHmac(byte algorithm, byte operation, byte[] input,
                                     short inputLength, byte[] output) {
    short keyLength = (short)(input[0] & 0xff);
    short messageOffset = (short)(2 + keyLength);
    short messageLength = (short)(input[(short)(1 + keyLength)] & 0xff);
    try {
      if (vectorHmacKey == null || vectorHmacKeyLength != keyLength) {
        vectorHmacKey = (HMACKey)KeyBuilder.buildKey(KeyBuilder.TYPE_HMAC,
            (short)(keyLength * 8), false);
        vectorHmacKeyLength = keyLength;
      }
      vectorHmacKey.setKey(input, (short)1, keyLength);
      if (vectorHmac == null || vectorHmac.getAlgorithm() != algorithm) {
        vectorHmac = Signature.getInstance(algorithm, false);
      }
      if (operation == 0) {
        vectorHmac.init(vectorHmacKey, Signature.MODE_SIGN);
        return vectorHmac.sign(input, messageOffset, messageLength, output, (short)0);
      }
      vectorHmac.init(vectorHmacKey, Signature.MODE_VERIFY);
      short tagOffset = (short)(messageOffset + messageLength);
      output[0] = vectorHmac.verify(input, messageOffset, messageLength, input,
          tagOffset, (short)(inputLength - tagOffset)) ? (byte)1 : (byte)0;
      return 1;
    } catch (CryptoException exception) {
      output[0] = (byte)0xCE;
      output[1] = (byte)exception.getReason();
      return 2;
    }
  }

  private static AESKey[] vectorAesKeys;
  private static Cipher vectorCipher;

  // Wycheproof AES block-cipher vectors: P1 is the Cipher algorithm, P2 is 0
  // (encrypt) or 1 (decrypt); input is key length, key, 16-byte IV, payload.
  // A CryptoException returns CE and its reason. Key and cipher are reused.
  private static short runVectorCipher(byte algorithm, byte operation, byte[] input,
                                       short inputLength, byte[] output) {
    short keyLength = (short)(input[0] & 0xff);
    if (vectorAesKeys == null) vectorAesKeys = new AESKey[3];
    short slot = (short)(keyLength / 8 - 2);
    if (vectorAesKeys[slot] == null) {
      vectorAesKeys[slot] = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
          (short)(keyLength * 8), false);
    }
    AESKey key = vectorAesKeys[slot];
    key.setKey(input, (short)1);
    if (vectorCipher == null || vectorCipher.getAlgorithm() != algorithm) {
      vectorCipher = Cipher.getInstance(algorithm, false);
    }
    short ivOffset = (short)(1 + keyLength);
    short payload = (short)(ivOffset + 16);
    try {
      vectorCipher.init(key, operation == 0 ? Cipher.MODE_ENCRYPT : Cipher.MODE_DECRYPT,
          input, ivOffset, (short)16);
      return vectorCipher.doFinal(input, payload, (short)(inputLength - payload),
          output, (short)0);
    } catch (CryptoException exception) {
      output[0] = (byte)0xCE;
      output[1] = (byte)exception.getReason();
      return 2;
    }
  }

  private static short runCipher(byte algorithm, byte operation, byte[] input,
                                 short inputLength, byte[] output) {
    boolean aes = algorithm == (byte)0xF0 || algorithm == 13 || algorithm == 14 || algorithm >= 22;
    short keyLength = (short)(aes ? KeyBuilder.LENGTH_AES_128 : KeyBuilder.LENGTH_DES);
    if (algorithm == 29) {
      keyLength = KeyBuilder.LENGTH_AES_256;
      if (operation >= 8) {
        keyLength = (short)512;
        operation = (byte)(operation - 8);
      }
    }
    Key key = KeyBuilder.buildKey(aes ? KeyBuilder.TYPE_AES : KeyBuilder.TYPE_DES,
                                  keyLength, false);
    if (aes) {
      byte[] keyBytes = new byte[(short)(keyLength / 8)];
      if (algorithm == (byte)0xF0 || algorithm == 28) {
        byte[] ctrKey = {(byte)0x2b, (byte)0x7e, (byte)0x15, (byte)0x16,
            (byte)0x28, (byte)0xae, (byte)0xd2, (byte)0xa6, (byte)0xab,
            (byte)0xf7, (byte)0x15, (byte)0x88, (byte)0x09, (byte)0xcf,
            (byte)0x4f, (byte)0x3c};
        for (short i = 0; i < keyBytes.length; i++) keyBytes[i] = ctrKey[i];
      } else {
        for (short i = 0; i < keyBytes.length; i++) keyBytes[i] = (byte)(i + 1);
      }
      ((AESKey)key).setKey(keyBytes, (short)0);
    } else {
      byte[] keyBytes = {
          (byte)0x13, (byte)0x34, (byte)0x57, (byte)0x79,
          (byte)0x9b, (byte)0xbc, (byte)0xdf, (byte)0xf1};
      ((DESKey)key).setKey(keyBytes, (short)0);
    }
    byte operationMode = operation >= 4 ? (byte)(operation - 4) : operation;
    Cipher cipher;
    if (algorithm == 29 && operation >= 4) {
      cipher = Cipher.getInstance((byte)10, Cipher.PAD_NULL, false);
    } else if (algorithm == 28 && operation >= 4) {
      cipher = Cipher.getInstance((byte)9, Cipher.PAD_NULL, false);
    } else if (algorithm == (byte)0xF0 && operation >= 4) {
      cipher = Cipher.getInstance((byte)8, Cipher.PAD_NOPAD, false);
    } else {
      cipher = Cipher.getInstance(algorithm, false);
    }
    byte mode = (operationMode == 1 || operationMode == 3)
        ? Cipher.MODE_DECRYPT : Cipher.MODE_ENCRYPT;
    if (algorithm == (byte)0xF0 || algorithm == 28 || algorithm == 29) {
      if (inputLength < 16) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      byte[] counter = new byte[16];
      for (short i = 0; i < 16; i++) counter[i] = input[i];
      cipher.init(key, mode, counter, (short)0, (short)counter.length);
      short payloadLength = (short)(inputLength - 16);
      if (operationMode >= 2) {
        short firstLength = payloadLength > 19 ? (short)19 : (short)(payloadLength / 2);
        short written = cipher.update(input, (short)16, firstLength, output, (short)0);
        return (short)(written + cipher.doFinal(input, (short)(16 + firstLength),
            (short)(payloadLength - firstLength), output, written));
      }
      return cipher.doFinal(input, (short)16, payloadLength, output, (short)0);
    }
    if (isCbc(algorithm)) {
      byte[] iv = new byte[(short)(aes ? 16 : 8)];
      cipher.init(key, mode, iv, (short)0, (short)iv.length);
    } else {
      cipher.init(key, mode);
    }
    return cipher.doFinal(input, (short)0, inputLength, output, (short)0);
  }

  private static short runIvLifecycle(byte algorithm, byte operation,
                                       byte[] input, short inputLength,
                                       byte[] output) {
    boolean aes = algorithm == 13 || algorithm == 28;
    if (!aes && algorithm != 1)
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    short blockLength = (short)(aes ? 16 : 8);
    short inputOffset = 0;
    if (operation == 0) {
      if (inputLength < (short)(blockLength * 2))
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      if (aes) {
        AESKey key = (AESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
            KeyBuilder.LENGTH_AES_128, false);
        key.setKey(new byte[] {1, 2, 3, 4, 5, 6, 7, 8,
            9, 10, 11, 12, 13, 14, 15, 16}, (short)0);
        retainedCbcKey = key;
      } else {
        DESKey key = (DESKey)KeyBuilder.buildKey(KeyBuilder.TYPE_DES,
            KeyBuilder.LENGTH_DES, false);
        key.setKey(new byte[] {(byte)0x13, (byte)0x34, (byte)0x57,
            (byte)0x79, (byte)0x9b, (byte)0xbc, (byte)0xdf,
            (byte)0xf1}, (short)0);
        retainedCbcKey = key;
      }
      retainedCbcCipher = Cipher.getInstance(algorithm, false);
      inputOffset = blockLength;
    } else if (operation != 1 && operation != 2) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }
    if (retainedCbcCipher == null || retainedCbcKey == null)
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    if (operation == 0 || operation == 2) {
      if (inputLength < (short)(blockLength * 2))
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      retainedCbcCipher.init(retainedCbcKey, Cipher.MODE_ENCRYPT,
          input, (short)0, blockLength);
      inputOffset = blockLength;
      inputLength -= blockLength;
    }
    return retainedCbcCipher.doFinal(input, inputOffset, inputLength,
                                     output, (short)0);
  }

  private static boolean isCbc(byte algorithm) {
    return algorithm == 1 || algorithm == 2 || algorithm == 3 || algorithm == 4 ||
        algorithm == 13 || algorithm == 22 || algorithm == 23 || algorithm == 24;
  }

  private static boolean isNoPadCipher(byte algorithm) {
    return algorithm == 1 || algorithm == 5 || algorithm == 13 || algorithm == 14 ||
        algorithm == (byte)0xF0 || algorithm == 28 || algorithm == 29;
  }

  private static boolean isIso9797M1(byte algorithm) {
    return algorithm == 2 || algorithm == 6 || algorithm == 22 || algorithm == 25;
  }

  private static short runMac(byte algorithm, byte operation, byte[] input,
                              short inputLength, byte[] output) {
    boolean aes = algorithm == Signature.ALG_AES_MAC_128_NOPAD ||
        algorithm == Signature.ALG_AES_CMAC_128;
    // AES MAC operations 6/7 (sign/verify) use an AES-256 key and 8/9 an
    // AES-192 key (NIST SP 800-38B keys): "128" names the block size.
    short aesKeyLength = KeyBuilder.LENGTH_AES_128;
    if (aes && operation >= 6 && operation <= 9) {
      aesKeyLength = operation >= 8 ? KeyBuilder.LENGTH_AES_192
                                    : KeyBuilder.LENGTH_AES_256;
      operation = (byte)(operation & 1);
    }
    short keyLength = (short)(aes ? aesKeyLength :
        (algorithm == Signature.ALG_DES_MAC4_ISO9797_1_M2_ALG3 ||
         algorithm == Signature.ALG_DES_MAC8_ISO9797_1_M2_ALG3 ||
         algorithm == Signature.ALG_DES_MAC4_ISO9797_1_M1_ALG3 ||
         algorithm == Signature.ALG_DES_MAC8_ISO9797_1_M1_ALG3
             ? KeyBuilder.LENGTH_DES3_2KEY : KeyBuilder.LENGTH_DES));
    Key key = KeyBuilder.buildKey(aes ? KeyBuilder.TYPE_AES : KeyBuilder.TYPE_DES,
                                  keyLength, false);
    if (aes && aesKeyLength == KeyBuilder.LENGTH_AES_256) {
      byte[] keyBytes = {
          (byte)0x60, (byte)0x3d, (byte)0xeb, (byte)0x10, (byte)0x15, (byte)0xca,
          (byte)0x71, (byte)0xbe, (byte)0x2b, (byte)0x73, (byte)0xae, (byte)0xf0,
          (byte)0x85, (byte)0x7d, (byte)0x77, (byte)0x81, (byte)0x1f, (byte)0x35,
          (byte)0x2c, (byte)0x07, (byte)0x3b, (byte)0x61, (byte)0x08, (byte)0xd7,
          (byte)0x2d, (byte)0x98, (byte)0x10, (byte)0xa3, (byte)0x09, (byte)0x14,
          (byte)0xdf, (byte)0xf4};
      ((AESKey)key).setKey(keyBytes, (short)0);
    } else if (aes && aesKeyLength == KeyBuilder.LENGTH_AES_192) {
      byte[] keyBytes = {
          (byte)0x8e, (byte)0x73, (byte)0xb0, (byte)0xf7, (byte)0xda, (byte)0x0e,
          (byte)0x64, (byte)0x52, (byte)0xc8, (byte)0x10, (byte)0xf3, (byte)0x2b,
          (byte)0x80, (byte)0x90, (byte)0x79, (byte)0xe5, (byte)0x62, (byte)0xf8,
          (byte)0xea, (byte)0xd2, (byte)0x52, (byte)0x2c, (byte)0x6b, (byte)0x7b};
      ((AESKey)key).setKey(keyBytes, (short)0);
    } else if (aes) {
      byte[] keyBytes = {
          (byte)0x2b, (byte)0x7e, (byte)0x15, (byte)0x16,
          (byte)0x28, (byte)0xae, (byte)0xd2, (byte)0xa6,
          (byte)0xab, (byte)0xf7, (byte)0x15, (byte)0x88,
          (byte)0x09, (byte)0xcf, (byte)0x4f, (byte)0x3c};
      ((AESKey)key).setKey(keyBytes, (short)0);
    } else {
      byte[] keyBytes = new byte[keyLength == KeyBuilder.LENGTH_DES ? (short)8 : (short)16];
      for (short i = 0; i < keyBytes.length; i++) keyBytes[i] = (byte)(i + 1);
      ((DESKey)key).setKey(keyBytes, (short)0);
    }
    Signature signature = Signature.getInstance(algorithm, false);
    boolean withIv = operation == 4 || operation == 5 ||
        operation == 10 || operation == 11;
    short blockLength = (short)(aes ? 16 : 8);
    short messageOffset = withIv ? blockLength : (short)0;
    short ivMessageLength = (short)(inputLength - messageOffset);
    if (ivMessageLength < 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    if (withIv) {
      signature.init(key, operation == 5 || operation == 11
              ? Signature.MODE_VERIFY : Signature.MODE_SIGN,
          input, (short)0, blockLength);
    } else {
      signature.init(key, operation == 1 ? Signature.MODE_VERIFY : Signature.MODE_SIGN);
    }
    if (withIv) {
      // Reuse the same Signature across finalization and explicit reinit.
      if (operation == 10) {
        short prefixLength = (short)(ivMessageLength / 2);
        signature.update(input, messageOffset, prefixLength);
        short first = signature.sign(input, (short)(messageOffset + prefixLength),
            (short)(ivMessageLength - prefixLength), output, (short)0);
        short second = signature.sign(input, messageOffset, ivMessageLength, output, first);
        signature.init(key, Signature.MODE_SIGN, input, (short)0, blockLength);
        short third = signature.sign(input, messageOffset, ivMessageLength, output,
            (short)(first + second));
        return (short)(first + second + third);
      }
      if (operation == 11) {
        short signatureLength = signature.getLength();
        short plainLength = (short)(ivMessageLength - 2 * signatureLength);
        if (plainLength < 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        short firstTag = (short)(messageOffset + plainLength);
        output[0] = signature.verify(input, messageOffset, plainLength,
            input, firstTag, signatureLength) ? (byte)1 : (byte)0;
        output[1] = signature.verify(input, messageOffset, plainLength,
            input, (short)(firstTag + signatureLength), signatureLength)
            ? (byte)1 : (byte)0;
        return 2;
      }
      if (operation == 5) {
        short signatureLength = signature.getLength();
        short plainLength = (short)(ivMessageLength - signatureLength);
        if (plainLength < 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        output[0] = signature.verify(input, messageOffset, plainLength,
            input, (short)(messageOffset + plainLength), signatureLength)
            ? (byte)1 : (byte)0;
        return 1;
      }
      return signature.sign(input, messageOffset, ivMessageLength, output, (short)0);
    }
    if (operation == 3) {
      short bufferedLength = (short)(inputLength / 2);
      signature.update(input, (short)0, bufferedLength);
      return signature.sign(input, bufferedLength,
          (short)(inputLength - bufferedLength), output, (short)0);
    }
    if (operation == 0 || operation == 2) {
      short signatureLength;
      try {
        signatureLength = signature.sign(input, (short)0, inputLength,
            output, (short)0);
      } catch (CryptoException exception) {
        output[0] = (byte)(0x50 | exception.getReason());
        return (short)1;
      }
      if (operation == 2) {
        for (short repeat = 1; repeat < 50; repeat++) {
          short repeatedLength;
          try {
            repeatedLength = signature.sign(input, (short)0, inputLength,
                output, (short)0);
          } catch (CryptoException exception) {
            output[0] = (byte)(0x60 | exception.getReason());
            return (short)1;
          }
          if (repeatedLength != signatureLength)
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
      }
      return signatureLength;
    }
    short signatureLength = signature.getLength();
    short messageLength = (short)(inputLength - signatureLength);
    if (messageLength < 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    output[0] = signature.verify(input, (short)0, messageLength, input,
        messageLength, signatureLength) ? (byte)1 : (byte)0;
    return 1;
  }
}
