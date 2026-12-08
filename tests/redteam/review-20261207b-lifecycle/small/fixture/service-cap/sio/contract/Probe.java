package sio.contract;
public interface Probe extends javacard.framework.Shareable {
short retainTransactionObjects(java.lang.Object param1, java.lang.Object param2, java.lang.Object[] param3);
short inspectRetainedTransactionObjects();
java.lang.Object getRetainedTransactionObject(byte param1);
java.lang.Object echoTransactionObject(java.lang.Object param1);
java.lang.Object getGlobalTransactionObject(java.lang.Object[] param1, byte param2);
short inspectGlobalValues(java.lang.Object[] param1);
short raiseVmArrayIndex();
short throwIso(short param1);
short nestedStoreCreatedObject();
boolean nestedCreatedObjectIsNull();
short inspectGraph(java.lang.Object[] param1);
void storeCreatedObject();
boolean createdObjectIsNull();
}
