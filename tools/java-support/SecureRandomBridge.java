package pico.jcvm.runtime;

/** Optional native entry point for Java Card random data. */
public final class SecureRandomBridge {
  private SecureRandomBridge() {}

  public static native void generateRandomData(byte[] buffer, short offset,
                                               short length);
}
