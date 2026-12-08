package capdiff.lib;

public final class Exported {
  public static short VALUE = 0x2468;

  private Exported() {
  }

  public static short value(short input) {
    return (short) (input + 1);
  }
}
