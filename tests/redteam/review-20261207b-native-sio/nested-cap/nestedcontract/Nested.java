package nestedcontract;
public interface Nested extends javacard.framework.Shareable {
short call(byte param1, short param2);
byte[] globalResult(byte param1);
}
