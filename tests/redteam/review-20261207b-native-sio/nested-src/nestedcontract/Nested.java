package nestedcontract;
public interface Nested extends javacard.framework.Shareable {
  short call(byte operation, short value);
  byte[] globalResult(byte operation);
}
