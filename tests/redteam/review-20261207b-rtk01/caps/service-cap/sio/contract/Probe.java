package sio.contract;
public interface Probe extends javacard.framework.Shareable {
void readGlobal(java.lang.Object[] param1, byte[] param2);
void collisionGlobal(java.lang.Object[] param1, byte[] param2);
void prepareSecurityState();
void securityState(byte[] param1);
void gcAndSecurityState(byte[] param1);
short inspectPrivateArray(byte[] param1);
short validControl();
}
