package staticoffset.lib;

/**
 * Security regression fixture for gap G3 (docs/security/check-inventory.md):
 * the shorts sit at non-zero offsets in the static image, so a client's
 * external getstatic/putstatic resolves to the wrong slot if the export
 * offset is used without byte-order conversion.
 */
public final class Statics {
  public static byte[] REF;
  public static short FIRST;
  public static short SECOND;
}
