package rtklib;

public final class ArrayFactory {
  private static T[] retained;
  private static T original;

  private static void p0() {}
  private static void p1() {}
  private static void p2() {}
  private static void p3() {}
  private static void p4() {}
  private static void p5() {}
  private static void p6() {}

  public static Object create() {
    p0(); p1(); p2(); p3(); p4(); p5(); p6();
    retained = new T[1];
    original = new T();
    retained[0] = original;
    return retained;
  }

  public static short retainedState() {
    if (retained == null || original == null) return 0;
    Object current = retained[0];
    short state = 0;
    if (current == original) state |= 1;
    if (current instanceof T) state |= 2;
    return state;
  }
}
