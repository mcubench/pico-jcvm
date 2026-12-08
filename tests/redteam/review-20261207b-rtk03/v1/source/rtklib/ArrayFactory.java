package rtklib;

import javacard.framework.JCSystem;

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

  public static void bootstrap() {
    p0(); p1(); p2(); p3(); p4(); p5(); p6();
    retained = new T[1];
    original = new T();
    retained[0] = original;
  }

  public static Object create() { return retained; }

  public static short retainedState() {
    if (retained == null || original == null) return 0;
    Object current = retained[0];
    short state = 0;
    if (current == original) state |= 1;
    if (current instanceof T) state |= 2;
    return state;
  }

  public static short arrayLength() { return (short) retained.length; }
  public static byte arrayTransient() { return JCSystem.isTransient(retained); }
  public static byte elementTransient() { return JCSystem.isTransient(retained[0]); }
  public static short readRetained() { return T.readPrivate(retained[0]); }
  public static void writeRetained(short value) { T.writePrivate(retained[0], value); }

  public static short sameTypeControl() {
    T saved = retained[0];
    T legitimate = new T((short) 0x2345);
    retained[0] = legitimate;
    short result = (short) 0x6E10;
    if (retained[0] == legitimate && readRetained() == (short) 0x2345 && retained[0] instanceof T) {
      result = (short) 0xC103;
    }
    retained[0] = saved;
    return result;
  }

  public static short legitimateNegative() {
    try {
      Object primitive = new byte[1];
      T[] invalid = (T[]) primitive;
      return invalid == null ? (short) 0x6E11 : (short) 0x6E12;
    } catch (ClassCastException expected) {
      return (short) 0xC103;
    }
  }
}
