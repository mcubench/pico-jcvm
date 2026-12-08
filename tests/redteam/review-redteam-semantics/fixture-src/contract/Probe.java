package sio.contract;

import javacard.framework.Shareable;

public interface Probe extends Shareable {
  short retainTransactionObjects(Object persistent, Object transientValue);
  short inspectRetainedTransactionObjects();
  Object getRetainedTransactionObject(byte which);
  short raiseVmArrayIndex();
}
