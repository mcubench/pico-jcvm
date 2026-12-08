package rtkattack;

public class U {
  private short value;

  public U() { value = (short) 0x5678; }
  public short readIndependent() { return value; }
  public void writeIndependent(short newValue) { value = newValue; }
}
