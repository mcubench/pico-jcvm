package javacardx.security.pqc;

import javacard.security.PrivateKey;

/** Java Card 3.2 preview: ML-KEM private key (seed or expanded). */
public interface MLKEMPrivateKey extends EncodableKey, PrivateKey {
  short getPublicKey(byte[] value, short offset);
}
