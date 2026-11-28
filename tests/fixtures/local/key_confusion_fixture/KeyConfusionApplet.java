package keyconfusion.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.security.CryptoException;
import javacard.security.HMACKey;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.KeyAgreement;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.PrivateKey;
import javacard.security.RandomData;
import javacard.security.Signature;

/**
 * Security regression fixture for gap G1 (docs/security/check-inventory.md):
 * Signature and KeyAgreement natives must reject a non-key javacard.security object passed as
 * a Key. tools/build-key-confusion-fixture removes the checkcasts in asKey() and
 * asPrivateKey(),
 * as a hostile CAP can, because there is no on-card verifier.
 *
 * INS 10, P1 = confused object (0 KeyPair, 1 MessageDigest, 2 RandomData,
 * 3 the HMAC Signature), P2 = target (0 HMAC-SHA256 Signature, 1 ECDSA-SHA256
 * Signature, 2 ECDH KeyAgreement).
 * INS 11, P2 as above: control init with a genuine key.
 * Response: outcome, reason. 01 rr = CryptoException rr; 03 Security-,
 * 04 ClassCast-, 05 NullPointer-, 06 ArrayIndexOutOfBounds-, 08 IndexOutOfBounds-,
 * 09 ArrayStore-, 07 rr other CardRuntimeException rr, 02 other RuntimeException; FF 00 = init accepted the object.
 */
public final class KeyConfusionApplet extends Applet {
  private final Signature hmac;
  private final Signature ecdsa;
  private final KeyAgreement ecdh;
  private final Object[] confused;
  private final HMACKey hmacKey;
  private final KeyPair ecPair;

  private KeyConfusionApplet() {
    hmac = Signature.getInstance(Signature.ALG_HMAC_SHA_256, false);
    ecdsa = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
    ecdh = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH, false);
    ecPair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
    confused = new Object[] {
        new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256),
        MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false),
        RandomData.getInstance(RandomData.ALG_SECURE_RANDOM),
        hmac};
    hmacKey = (HMACKey) KeyBuilder.buildKey(
        KeyBuilder.TYPE_HMAC, KeyBuilder.LENGTH_HMAC_SHA_256_BLOCK_64, false);
    byte[] material = new byte[32];
    hmacKey.setKey(material, (short) 0, (short) 32);
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new KeyConfusionApplet();
  }

  /** The build removes this checkcast. */
  private static Key asKey(Object value) {
    return (Key) value;
  }

  /** The build removes this checkcast. */
  private static PrivateKey asPrivateKey(Object value) {
    return (PrivateKey) value;
  }

  public void process(APDU apdu) {
    if (selectingApplet()) {
      return;
    }
    byte[] buffer = apdu.getBuffer();
    byte ins = buffer[ISO7816.OFFSET_INS];
    byte p1 = buffer[ISO7816.OFFSET_P1];
    byte p2 = buffer[ISO7816.OFFSET_P2];
    if (ins == (byte) 0x02) {
      return;
    }
    if ((ins != (byte) 0x10 && ins != (byte) 0x11) || p2 < 0 || p2 > 2
        || p1 < 0 || p1 >= (short) confused.length) {
      ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
    }
    boolean confusedCase = ins == (byte) 0x10;
    if (!confusedCase && p2 != 0) {
      ecPair.genKeyPair();
    }
    byte outcome = (byte) 0xFF;
    byte reason = 0;
    try {
      if (p2 == 2) {
        // No checkcast in this method: asPrivateKey() has its cast removed.
        ecdh.init(confusedCase ? asPrivateKey(confused[p1]) : ecPair.getPrivate());
      } else {
        Key key = confusedCase ? asKey(confused[p1])
            : (p2 == 0 ? (Key) hmacKey : ecPair.getPrivate());
        (p2 == 0 ? hmac : ecdsa).init(key, Signature.MODE_SIGN);
      }
    } catch (CryptoException e) {
      outcome = 0x01;
      reason = (byte) e.getReason();
    } catch (SecurityException e) {
      outcome = 0x03;
    } catch (ClassCastException e) {
      outcome = 0x04;
    } catch (NullPointerException e) {
      outcome = 0x05;
    } catch (ArrayIndexOutOfBoundsException e) {
      outcome = 0x06;
    } catch (IndexOutOfBoundsException e) {
      outcome = 0x08;
    } catch (ArrayStoreException e) {
      outcome = 0x09;
    } catch (CardRuntimeException e) {
      outcome = 0x07;
      reason = (byte) e.getReason();
    } catch (RuntimeException e) {
      outcome = 0x02;
    }
    buffer[0] = outcome;
    buffer[1] = reason;
    apdu.setOutgoingAndSend((short) 0, (short) 2);
  }
}
