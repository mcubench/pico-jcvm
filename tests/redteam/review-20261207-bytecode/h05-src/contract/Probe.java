package contract;
import javacard.framework.Shareable;
public interface Probe extends Shareable {
  short shortResult();
  byte[] referenceResult();
}
