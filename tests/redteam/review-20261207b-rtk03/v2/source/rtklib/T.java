package rtklib;

public class T {
  private short value;

  public T() { value = (short) 0x1234; }
  public T(short initial) { value = initial; }

  private short getPrivate() { return value; }
  private void setPrivate(short newValue) { value = newValue; }

  public static short readPrivate(T object) { return object.getPrivate(); }
  public static void writePrivate(T object, short newValue) { object.setPrivate(newValue); }
}
