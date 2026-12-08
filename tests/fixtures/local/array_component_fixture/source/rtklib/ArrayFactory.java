package rtklib;

public final class ArrayFactory {
  private static void p0() {}
  private static void p1() {}
  private static void p2() {}
  private static void p3() {}
  private static void p4() {}
  private static void p5() {}
  private static void p6() {}

  public static Object create(boolean fill) {
    // Keep T at CP index 8, matching the generated callers' cast entry.
    p0(); p1(); p2(); p3(); p4(); p5(); p6();
    T[] result = new T[1];
    if (fill) result[0] = new T();
    return result;
  }
}
