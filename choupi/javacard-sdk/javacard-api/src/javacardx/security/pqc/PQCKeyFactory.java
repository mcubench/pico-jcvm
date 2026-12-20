package javacardx.security.pqc;

import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;

/**
 * Java Card 3.2 preview PQC key factory (layout per the SDK 26.1 export file).
 * The ROM-mask build replaces the static methods with native dispatch.
 */
public final class PQCKeyFactory {
  public static final short ATTR_SEED = 16384;

  PQCKeyFactory() {}

  public static Key buildKey(short algName, short attributes)
      throws CryptoException {
    return null;
  }

  public static void generateKeyPair(PublicKey publicKey,
                                     PrivateKey privateKey)
      throws CryptoException {}

  public static void generateKeyPair(PrivateKey privateKeySeed,
                                     PublicKey publicKeyExpanded,
                                     PrivateKey privateKeyExpanded)
      throws CryptoException {}
}
