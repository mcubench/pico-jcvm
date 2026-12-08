package sio.contract;

import javacard.framework.Shareable;

public interface Probe extends Shareable {
  short retainTransactionObjects(Object persistent, Object transientValue,
                                 Object[] global);
  short inspectRetainedTransactionObjects();
  Object getRetainedTransactionObject(byte which);
  Object echoTransactionObject(Object value);
  Object getGlobalTransactionObject(Object[] global, byte which);
  short inspectGlobalValues(Object[] global);
  short raiseVmArrayIndex();
}
