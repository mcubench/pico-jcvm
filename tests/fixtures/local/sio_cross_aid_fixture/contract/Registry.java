package sio.contract;

/** Library static for review findings #1 and #19. */
public final class Registry {
  /** Written and read from different applet contexts (#1, #19). */
  public static Object slot;

  public static void put(Object value) {
    slot = value;
  }

  public static Object get() {
    return slot;
  }

  /** A1: library code stores into and loads from a caller's global array. */
  public static void putAt(Object[] array, Object value) {
    array[0] = value;
  }

  public static Object getAt(Object[] array) {
    return array[0];
  }

  /** RTK3-G01 A-1: an SIO call issued from this library's frame. */
  public static boolean echoSame(Probe probe, byte[] value) {
    return probe.echoArray(value) == value;
  }

  public static short peek(LibPeek target, byte[] value) {
    return target.peek(value);
  }

  public static void stash(LibPeek target, byte[] value) {
    target.stash(value);
  }

  /** Candidate 2: a library-frame store into a caller-owned instance field. */
  public static void setHolder(Holder holder, byte[] value) {
    holder.f = value;
  }

  /** Candidate 1: reference equality evaluated in a library frame. */
  public static boolean sameField(Holder holder, byte[] value) {
    return holder.f == value;
  }

  public static boolean isEmpty() {
    return slot == null;
  }
}
