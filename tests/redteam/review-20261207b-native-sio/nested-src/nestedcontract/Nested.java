package nestedcontract;
public interface Nested extends javacard.framework.Shareable {
  short call(byte operation, short value);
  byte[] globalResult(byte operation);
  void keep(byte root, Object value);
  void keepInGlobal(Object[] global, Object value);
  short kept(byte root);
  void clearKeeps();
  boolean caughtIsNull();
}
