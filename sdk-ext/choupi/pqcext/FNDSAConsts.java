package choupi.pqcext;

/**
 * CHOUPI extension constants for FN-DSA (pre-standard FIPS 206), SPEC INV-07.
 *
 * <p>Compile-time only. Put this class on the javac classpath, never in the
 * converter's class directory: the fields are compile-time constants, so javac
 * inlines them and the CAP imports no extra package. The card accepts these
 * values in the Java Card 3.2 preview API:
 *
 * <pre>
 * Key sk = PQCKeyFactory.buildKey(FNDSAConsts.FN_DSA_512, (short) 0x8000);
 * Key pk = PQCKeyFactory.buildKey(FNDSAConsts.FN_DSA_512, (short) 0);
 * PQCKeyFactory.generateKeyPair((PublicKey) pk, (PrivateKey) sk);
 * Signature s = Signature.getInstance(MessageDigest.ALG_NULL,
 *     FNDSAConsts.SIG_CIPHER_FN_DSA, Cipher.PAD_NULL, false);
 * </pre>
 *
 * <p>Seed keys (ATTR_SEED) and HashFN-DSA are not supported. The values may
 * change once FIPS 206 or an official Java Card assignment is final.
 */
public final class FNDSAConsts {
  /** NamedParameterSpec name of FN-DSA-512. */
  public static final short FN_DSA_512 = (short) 0x7E01;
  /** NamedParameterSpec name of FN-DSA-1024. */
  public static final short FN_DSA_1024 = (short) 0x7E02;
  /** Signature cipher algorithm: pure FN-DSA with optional context. */
  public static final byte SIG_CIPHER_FN_DSA = (byte) 0x70;
  /** Signature cipher algorithm: FN-DSA on an external 64-byte mu. */
  public static final byte SIG_CIPHER_FN_DSA_EXTERNAL_MU = (byte) 0x71;
  /** Key.getType() of FN-DSA keys. */
  public static final byte TYPE_FN_DSA = (byte) 0x70;

  private FNDSAConsts() {}
}
